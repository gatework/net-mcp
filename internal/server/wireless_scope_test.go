package server

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestWirelessSensitiveArguments(t *testing.T) {
	t.Parallel()
	op := operator.Operation{ID: "wireless.auth.live", InputSchema: map[string]any{"properties": map[string]any{
		"method": true, "user": true, "ssid": true, "include_sensitive": true,
	}}}
	for _, enabled := range []bool{false, true, false} {
		g := argumentGrants{artifacts: true, export: true, wirelessSensitive: enabled}
		visible, ok := g.project(op)
		if !ok {
			t.Fatal("lost public query")
		}
		props, _ := visible.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"user", "ssid", "include_sensitive", "method"} {
			want := enabled || key == "method"
			if (props[key] != nil) != want || g.allows(op, key) != want {
				t.Fatalf("grant=%t %s mismatched discovery and invocation", enabled, key)
			}
		}
	}
}

func TestWirelessVerificationGrantAndIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yml")
	const policyText = "environment: lab\nactors: {alice: [{role: admin, modules: [wireless, fabric], permissions: [read, verify]}]}\n"
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	store, err := security.Open(ctx, filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy, err := store.LoadPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(ctx, "admin", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service := &Managed{module: "wireless", store: store, policyPath: policyPath}
	id := Identity{Policy: policy, Token: token}
	d := device.Device{ID: "ac1", Site: "west", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
	verify := operator.Operation{ID: "wireless.change.verify"}
	withGrant, code := service.authorizeScope(ctx, id, verify, access{"verify", "receipt"}, nil)
	allow := operator.DeviceAuthorization(withGrant)
	if code != "" || allow == nil || !allow("wireless", d) || allow("fabric", d) {
		t.Fatal("missing environment verification grant or module isolation")
	}
	narrowed := verify.WithDeviceAuthorization(ctx, func(string, device.Device) bool { return false })
	withGrant, code = service.authorizeScope(narrowed, id, verify, access{"verify", "receipt"}, nil)
	if code != "" || operator.DeviceAuthorization(withGrant)("wireless", d) {
		t.Fatal("verification ignored an existing restriction")
	}

	// A global admission has no owner-bound receipt. Even a still-matching
	// controller requires a fresh admission when global access is removed.
	const limited = "environment: lab\nactors: {alice: [{role: admin, modules: [wireless], scope: [site=west]}]}\n"
	if err := os.WriteFile(policyPath, []byte(limited), 0600); err != nil {
		t.Fatal(err)
	}
	if allow("wireless", d) {
		t.Fatal("global verification continued under a newly restricted policy")
	}
	checkVerificationRevocation(t, service, id, policyText, d, allow)
}

func checkVerificationRevocation(t *testing.T, service *Managed, id Identity, original string, d device.Device, allow func(string, device.Device) bool) {
	t.Helper()
	const removed = "environment: lab\nactors: {alice: [{role: viewer, modules: [wireless], permissions: [read]}]}\n"
	if err := os.WriteFile(service.policyPath, []byte(removed), 0600); err != nil {
		t.Fatal(err)
	}
	if allow("wireless", d) {
		t.Fatal("accepted revoked policy on the next verification callback")
	}
	if err := os.WriteFile(service.policyPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if !allow("wireless", d) {
		t.Fatal("original verification grant was not restored")
	}
	if err := service.store.Revoke(t.Context(), "admin", id.Token.ID); err != nil {
		t.Fatal(err)
	}
	if allow("wireless", d) {
		t.Fatal("accepted revoked token on the next verification callback")
	}
}

func TestWirelessOfflineDeviceFilterUsesRequestPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yml")
	const text = "environment: lab\nactors: {alice: [{role: viewer, modules: [wireless], scope: [site=west]}]}\n"
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: policy, Token: security.Token{Environment: "lab", Actor: "alice", ExpiresAt: time.Now().Add(time.Hour)}}
	// No credential store is needed for each row of an admitted offline read.
	service := Managed{module: "wireless"}
	ctx, code := service.authorizeScope(t.Context(), id, operator.Operation{ID: "wireless.client.list"}, access{"read", "device_filter"}, nil)
	allow := operator.DeviceAuthorization(ctx)
	if code != "" || allow == nil || !allow("wireless", device.Device{ID: "ac", Site: "west"}) || allow("wireless", device.Device{ID: "ac", Site: "east"}) {
		t.Fatal("incorrect request-scoped offline device filter")
	}
}
