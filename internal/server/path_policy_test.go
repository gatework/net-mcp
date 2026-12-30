package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func pathWithPolicy() operator.Operation {
	op := sampleOperation(pathID, "read")
	fields := op.InputSchema["properties"].(map[string]any)
	for _, key := range []string{"source", "destination", "service", "policy-snapshot"} {
		fields[key] = map[string]any{"type": "string"}
	}
	return op
}

func pathPolicyArgs() map[string]any {
	return map[string]any{"source": "192.0.2.2", "destination": "192.0.2.3", "policy-snapshot": strings.Repeat("a", 64), "service": "tcp/443"}
}

func checkPathFields(t *testing.T, schema map[string]any, want bool) {
	t.Helper()
	fields := schema["properties"].(map[string]any)
	if fields["source"] == nil || fields["destination"] == nil || (fields["policy-snapshot"] != nil) != want || (fields["service"] != nil) != want {
		t.Fatalf("policy visible=%t, got %v", want, fields)
	}
}

func TestPersonalPathPolicyTransport(t *testing.T) {
	t.Parallel()
	for _, build := range []func(string, []operator.Operation, string) (*mcp.Server, error){New, NewCompact} {
		for _, effect := range []string{"", "plan", "read"} {
			allowed := effect == "read"
			var calls atomic.Int32
			path := pathWithPolicy()
			invoke := path.Invoke
			path.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				calls.Add(1)
				allow := operator.DeviceAuthorization(ctx)
				if allow == nil || allow("firemon", device.Device{}) != allowed || !allow("fabric", device.Device{}) || allow("bam", device.Device{}) || allow("assurance", device.Device{}) {
					t.Error("path source permission escaped the personal catalog")
				}
				return invoke(ctx, args)
			}
			ops := []operator.Operation{path}
			if effect != "" {
				ops = append(ops, sampleOperation("firemon.search", effect))
			}
			s, err := build("test", ops, strings.Join(operator.IdentityFields(), ",")+",plan")
			if err != nil {
				t.Fatal(err)
			}
			client := resourceClient(t, s)
			found := false
			for tool, err := range client.Tools(t.Context(), nil) {
				if err != nil {
					t.Fatal(err)
				}
				switch tool.Name {
				case "netops_path":
					checkPathFields(t, tool.InputSchema.(map[string]any), allowed)
					found = true
				case readTool:
				default:
					continue
				}
				checkPersonalPathCall(t, client, tool.Name, &calls, allowed)
			}
			if !found {
				t.Fatal("ordinary path disappeared")
			}
			checkPathFields(t, path.InputSchema, true)
		}
	}
}

func checkPersonalPathCall(t *testing.T, c *mcp.ClientSession, name string, calls *atomic.Int32, allowed bool) {
	t.Helper()
	for _, args := range []map[string]any{{"source": "192.0.2.2", "destination": "192.0.2.3"}, pathPolicyArgs()} {
		want := allowed || args["service"] == nil
		before := calls.Load()
		if name == readTool {
			args = map[string]any{"operation": pathID, "arguments": args}
		}
		reply, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || reply.IsError == want || (calls.Load() == before+1) != want {
			t.Fatalf("%s: want permitted=%t, result=%v err=%v", name, want, reply, err)
		}
	}
}

func TestPersonalPathPolicyPreservesPrior(t *testing.T) {
	t.Parallel()
	op := pathWithPolicy()
	previous := op.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool {
		return module == "bam" || module == "swtele"
	})
	ops := bindPersonalPath([]operator.Operation{op, sampleOperation("firemon.search", "read")})
	if _, err := ops[0].Invoke(previous, pathPolicyArgs()); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("prior Firemon denial lost", err)
	}
	allow := operator.DeviceAuthorization(personalPathScope(previous, op, true))
	if allow("fabric", device.Device{}) || !allow("bam", device.Device{}) || !allow("swtele", device.Device{}) {
		t.Fatal("prior attachment or registration filters changed")
	}
	filtered := bindPersonalPath([]operator.Operation{op})
	prior := op.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	if _, err := filtered[0].Invoke(prior, pathPolicyArgs()); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("unlisted Firemon source granted", err)
	}
}

func TestManagedPathPolicyVisibility(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "policy.yml")
	const policy = `environment: lab
actors:
  all: [{role: admin, modules: [netops, swtele, wireless, firemon, fabric]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}]
  scoped: [{role: admin, modules: [netops, swtele, wireless, fabric]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}, {role: viewer, modules: [firemon], scope: [site=west]}]
`
	if err := os.WriteFile(file, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Policy: p, Token: security.Token{Actor: "all", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour), Limits: security.Limits{Fields: operator.IdentityFields()}}}
	managed := func(module string, op operator.Operation, scope string) *Managed {
		t.Helper()
		reg, err := newCatalogRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		return &Managed{module: module, registry: reg, access: map[string]access{op.ID: {Permission: "read", Scope: scope}}, ceiling: map[string]bool{"read": true, "ip": true, "mac": true, "hostname": true, "interface_description": true}}
	}
	newPath := func(environment string, read bool) *Managed {
		m := managed("netops", pathWithPolicy(), "path_sources")
		fw := managed("firemon", sampleOperation("firemon.search", "read"), "environment")
		BindCatalogs(map[string]*Managed{"/mcp/netops": m, "/mcp/firemon": fw}, "lab", nil)
		fw.environment = environment
		fw.ceiling["read"] = read
		return m
	}
	m := newPath("lab", true)
	checkManagedPathPolicy(t, m, who, true)
	restricted := who
	restricted.Token.Limits.Modules = []string{"netops", "fabric", "swtele", "wireless"}
	checkManagedPathPolicy(t, m, restricted, false)
	restricted = who
	restricted.Token.Actor = "scoped"
	checkManagedPathPolicy(t, m, restricted, false)
	checkManagedPathPolicy(t, m, who, true)
	checkManagedPathPolicy(t, newPath("other", true), who, false)
	checkManagedPathPolicy(t, newPath("lab", false), who, false)
}

func checkManagedPathPolicy(t *testing.T, m *Managed, id Identity, allowed bool) {
	t.Helper()
	p, err := m.projection(t.Context(), id)
	if err != nil || p == nil || len(p.visible) != 1 {
		t.Fatal("lost original path", err)
	}
	op := p.visible[0]
	checkPathFields(t, op.InputSchema, allowed)
	if _, code := m.authorizeArgs(t.Context(), id, op, map[string]any{"source": "192.0.2.2", "destination": "192.0.2.3"}, p.visible); code != "" {
		t.Fatal("base path denied", code)
	}
	ctx, code := m.authorizeArgs(t.Context(), id, op, pathPolicyArgs(), p.visible)
	if allowed {
		allow := operator.DeviceAuthorization(ctx)
		if code != "" || allow == nil || !allow("firemon", device.Device{}) {
			t.Fatal("policy query denied", code)
		}
	} else if code != "permission_denied" {
		t.Fatal("restricted input admitted", code)
	}
	denied := op.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module != "firemon" })
	for _, args := range []map[string]any{pathPolicyArgs(), {"service": "tcp/443"}, {"policy-snapshot": strings.Repeat("a", 64)}} {
		if _, code := m.authorizeArgs(denied, id, op, args, p.visible); code != "permission_denied" {
			t.Fatalf("prior authorization ignored: %s", code)
		}
	}
}
