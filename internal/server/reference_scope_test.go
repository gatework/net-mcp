package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestFabricManagedScope(t *testing.T) {
	t.Parallel()
	policyPath := filepath.Join(t.TempDir(), "policy.yml")
	load := func(extra string) *security.Policy {
		t.Helper()
		if err := os.WriteFile(policyPath, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [fabric], permissions: [read, plan, save]}]}\n"+extra), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := security.LoadPolicy(policyPath)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	id := Identity{Policy: load(""), Token: security.Token{Actor: "alice", Environment: "lab", ID: "token", ExpiresAt: time.Now().Add(time.Hour)}}
	native := sampleOperation("fabric.collect.preview", "read")
	native.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		c, ok := operator.CallerFrom(ctx)
		if !ok || !c.Managed || c.SensitiveRead || len(c.Fields) > 0 || len(c.Key) != 32 {
			t.Fatal("unscoped provider")
		}
		d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1"), Name: "private-value", Platform: "cisco_nxos"}
		return map[string]any{"status": "ok", "result": map[string]any{"targets": []device.Device{d}}}, nil
	}
	save := sampleOperation("fabric.change.plan", "plan+save")
	ops := operator.DeclareAccess([]operator.Operation{native, save}, []operator.AccessGroup{
		{Names: "collect.preview", Permission: "read", Scope: "device_filter", Effect: "read"},
		{Names: "change.plan", Permission: "plan+save", Scope: "environment", Effect: "plan+save"},
	})
	store, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := NewManaged("fabric", "test", "", policyPath, ops, map[string]bool{"plan": true, "save": true, "read": true}, store, slog.New(slog.DiscardHandler), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	preview, ok := m.registry.Lookup(native.ID)
	if !ok {
		t.Fatal("missing preview")
	}
	if _, err = m.invoke(WithIdentity(t.Context(), id), preview, nil, nil); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("accepted without scope", err)
	}
	run := func(who Identity) []byte {
		t.Helper()
		ctx := WithIdentity(t.Context(), who)
		ctx = m.withDeviceFilter(ctx, who, preview, "read")
		result, err := m.invoke(ctx, preview, map[string]any{"select": []string{"id=leaf"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(result["result"])
		if err != nil || bytes.Contains(raw, []byte("private-value")) || bytes.Contains(raw, []byte("192.0.2.1")) || !bytes.Contains(raw, []byte("targets")) {
			t.Fatal("unsafe preview", err)
		}
		return raw
	}
	first := run(id)
	if !bytes.Equal(first, run(id)) {
		t.Fatal("unstable references")
	}
	if _, err = m.invoke(WithIdentity(t.Context(), id), save, nil, nil); err != nil {
		t.Fatal("missing composite grant", err)
	}
	id.Token.ID = "different"
	if bytes.Equal(first, run(id)) {
		t.Fatal("reused token reference")
	}
	id.Token.ID = "token"
	id.Policy = load("# changed\n")
	if bytes.Equal(first, run(id)) {
		t.Fatal("reused policy reference")
	}
	id.Token.Limits.Permissions = []string{"read", "plan"}
	if _, err = m.invoke(WithIdentity(t.Context(), id), save, nil, nil); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("saved without grant", err)
	}
}
