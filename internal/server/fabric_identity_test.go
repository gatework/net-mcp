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
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestManagedFabricScopedCaller(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors:\n  reader: [{role: viewer, modules: [fabric], scope: [site=west]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy, err := store.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(t.Context(), "maintainer", "reader", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: policy, Token: token, RequestID: "opaque-request"}
	ctx := WithIdentity(t.Context(), id)
	operation := sampleOperation("fabric.object.resolve", "read")
	operation.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		allow := operator.DeviceAuthorization(ctx)
		c, ok := operator.CallerFrom(ctx)
		if !ok || !c.Managed || c.Actor != "reader" || c.TokenID != token.ID || c.Environment != "lab" || c.PolicyDigest != policy.Digest() || len(c.Key) != 32 || len(c.Fields) != 0 || c.SensitiveRead {
			t.Error("missing or over-privileged caller")
		}
		if allow == nil || !allow("fabric", device.Device{ID: "leaf1", Site: "west"}) || allow("fabric", device.Device{ID: "leaf2", Site: "east"}) || allow("fabric", device.Device{}) {
			t.Error("member authorization not enforced")
		}
		actions := []any{map[string]any{"operation": "fabric.collect.preview", "arguments": map[string]any{}}}
		return map[string]any{
			"schema": "fabric.object.resolve.v1", "status": "ok",
			"result":   map[string]any{"id": "opaque-object", "actions": actions},
			"evidence": []any{"opaque-evidence"}, "issues": []any{}, "next_actions": actions,
		}, nil
	}
	ops := operator.DeclareAccess([]operator.Operation{operation, sampleOperation("fabric.collect.preview", "read")}, []operator.AccessGroup{{Effect: "read", Permission: "read", Scope: "device_filter", Names: "object.resolve collect.preview"}})
	m, err := NewManaged("fabric", "test", "", path, ops, map[string]bool{"read": true}, store, slog.Default(), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	BindCatalogs(map[string]*Managed{"/mcp/fabric": m}, "lab", ops)
	view, err := m.projection(ctx, id)
	if err != nil || view == nil || len(view.visible) != 2 || !view.available[nativeName(operation.ID)] || !view.available["fabric_collect_preview"] {
		t.Fatalf("unexpected scoped view: %v", err)
	}
	reply, err := m.call(ctx, operation, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: json.RawMessage("{}")}}, view.visible)
	if err != nil || reply.IsError {
		t.Fatalf("read failed: %v %v", err, reply)
	}
	text := reply.Content[0].(*mcp.TextContent).Text
	if text != string(reply.StructuredContent.(json.RawMessage)) || !strings.Contains(text, "opaque-object") || strings.Contains(text, "fabric.collect.preview") {
		t.Fatal("text and structured result must contain only the authorized JSON projection")
	}
}

func TestPersonalCallerLifetime(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, name := range []string{"GATEWORK_HOME", "GATEWORK_ENVIRONMENT", "GATEWORK_IDENTITY_KEY_FILE", "FABRIC_CONFIG"} {
		t.Setenv(name, "")
	}
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	bind := func(grants operator.Grants) []byte {
		t.Helper()
		op := sampleOperation("fabric.fact.list", "read")
		var caller operator.Caller
		op.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
			caller, _ = operator.CallerFrom(ctx)
			return map[string]any{}, ctx.Err()
		}
		ops := []operator.Operation{op}
		if err := personalIdentity(ops, grants); err != nil {
			t.Fatal(err)
		}
		if _, err := ops[0].Invoke(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(caller.Actor, "uid-") || caller.Managed || caller.Environment == "" || len(caller.Key) != 32 || caller.Fields["ip"] != grants["ip"] {
			t.Fatal("incomplete personal scope")
		}
		return caller.Key
	}
	if bytes.Equal(bind(nil), bind(nil)) {
		t.Fatal("ephemeral keys survived rebind")
	}
	path := filepath.Join(home, "identity")
	if err := os.WriteFile(path, bytes.Repeat([]byte{7}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_IDENTITY_KEY_FILE", path)
	one := bind(nil)
	if !bytes.Equal(one, bind(nil)) || bytes.Equal(one, bind(operator.Grants{"ip": true})) {
		t.Fatal("persistent keys must be stable only within one permission scope")
	}
}

func TestPersonalPatrolAndReviewShareScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, name := range []string{"GATEWORK_HOME", "GATEWORK_ENVIRONMENT", "GATEWORK_IDENTITY_KEY_FILE", "FABRIC_CONFIG"} {
		t.Setenv(name, "")
	}
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	var expected []byte
	var ops []operator.Operation
	for _, module := range []string{"netops", "baseline", "swtele", "fabric", "wireless", "firemon", "bam"} {
		for _, suffix := range []string{".patrol", ".review"} {
			op := sampleOperation(module+suffix, "read")
			op.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
				c, ok := operator.CallerFrom(ctx)
				if !ok || len(c.Key) != 32 || expected != nil && !bytes.Equal(expected, c.Key) {
					t.Fatalf("scope mismatch in %s%s", module, suffix)
				}
				expected = c.Key
				return nil, ctx.Err()
			}
			ops = append(ops, op)
		}
	}
	if err := personalIdentity(ops, operator.Grants{"read": true}); err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if _, err := op.Invoke(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPersonalPatrolResolvesEntryEnvironment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, name := range []string{"GATEWORK_HOME", "GATEWORK_ENVIRONMENT", "GATEWORK_IDENTITY_KEY_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	// A standalone app may have its own configured default. Do not look up
	// unrelated Fabric configuration for a non-Fabric summary.
	file := filepath.Join(home, "swtele.yml")
	if err := os.WriteFile(file, []byte("environment: campus\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SWTELE_CONFIG", file)
	t.Setenv("FABRIC_CONFIG", filepath.Join(home, "absent"))
	ops := []operator.Operation{sampleOperation("swtele.patrol", "read"), sampleOperation("swtele.review", "read")}
	var first []byte
	for i := range ops {
		ops[i].Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
			caller, ok := operator.CallerFrom(ctx)
			if !ok || caller.Environment != "campus" || first != nil && !bytes.Equal(first, caller.Key) {
				t.Fatal("wrong application scope")
			}
			first = caller.Key
			return nil, ctx.Err()
		}
	}
	if err := personalIdentity(ops, operator.Grants{"read": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := ops[0].Invoke(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ops[1].Invoke(t.Context(), map[string]any{"environment": "campus"}); err != nil {
		t.Fatal(err)
	}
}
