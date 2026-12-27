package server

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestScopedReceiptRequiresCurrentDeviceIdentity(t *testing.T) {
	for _, module := range []string{"fabric", "wireless"} {
		t.Run(module, func(t *testing.T) {
			testScopedReceipt(t, module)
		})
	}
}

func testScopedReceipt(t *testing.T, module string) {
	t.Helper()
	ctx, dir := t.Context(), t.TempDir()
	store, err := security.Open(ctx, filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policyPath := filepath.Join(dir, "policy.yaml")
	const policyText = "environment: lab\nactors: {alice: [{role: admin, modules: [fabric, wireless], scope: [site=west]}]}\n"
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(ctx, "maintainer", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pinned := device.Device{ID: "edge", Site: "west", Mgmt: netip.MustParseAddr("192.0.2.1")}
	p := security.Plan{Module: module, Action: "deploy", Reference: "r", Digest: strings.Repeat("a", 64), Review: "reviewed",
		Devices: []device.Device{pinned}, Targets: []string{pinned.ID}}
	c, err := store.Prepare(ctx, token, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(ctx, c.ID, token.Actor, "501", p.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := store.Claim(ctx, token, c.ID, p); err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	if err := store.AttachReceipt(ctx, c.ID, "native"); err != nil {
		t.Fatal(err)
	}
	m := Managed{store: store, module: module, policyPath: policyPath, inventory: filepath.Join(dir, "inventory.yaml")}
	op := operator.Operation{ID: module + ".change.verify"}
	id := Identity{Token: token, Policy: policy}
	for _, tc := range []struct{ row, want string }{
		{"{id: edge, mgmt: 192.0.2.1, site: west}", ""},
		{"{id: edge, mgmt: 192.0.2.1, site: east}", "permission_denied"},
		{"{id: replacement, mgmt: 192.0.2.1, site: west}", "permission_denied"},
		{"{id: edge, mgmt: 192.0.2.2, site: west}", "permission_denied"},
	} {
		if err := os.WriteFile(m.inventory, []byte("devices: ["+tc.row+"]\n"), 0600); err != nil {
			t.Fatal(err)
		}
		bound, code := m.authorizeScope(ctx, id, op, access{"verify", "receipt"}, map[string]any{"reference": "native"})
		if code != tc.want {
			t.Fatalf("inventory %s: decision %q, want %q", tc.row, code, tc.want)
		}
		if module == "wireless" && code == "" {
			allow := operator.DeviceAuthorization(bound)
			if allow == nil || !allow(module, pinned) || allow("netops", pinned) {
				t.Fatal("receipt missing a module-specific device grant")
			}
			moved := pinned
			moved.Site = "east"
			changed := pinned
			changed.Labels = map[string]string{"view": "alternate"}
			if allow(module, moved) || allow(module, changed) {
				t.Fatal("verification accepted drifted controller")
			}
			if err := os.WriteFile(m.inventory, []byte("devices: [{id: edge, mgmt: 192.0.2.1, site: west, labels: {view: alternate}}]\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, outcome := m.authorizeScope(ctx, id, op, access{"verify", "receipt"}, map[string]any{"reference": "native"}); outcome != "permission_denied" {
				t.Fatal("receipt admitted a different logical view")
			}
			if err := os.WriteFile(m.inventory, []byte("devices: ["+tc.row+"]\n"), 0600); err != nil {
				t.Fatal(err)
			}
			checkVerificationRevocation(t, &m, id, policyText, pinned, allow)
		}
	}
}
