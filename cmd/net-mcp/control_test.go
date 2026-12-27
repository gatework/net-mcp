package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
)

func TestControlPeerLifecycle(t *testing.T) {
	// Darwin limits the socket address to 104 bytes. t.TempDir may be longer.
	dir, err := os.MkdirTemp("/tmp", "mcp-control-") //nolint:usetesting // sockaddr_un has a platform-specific path length limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "control.sock")
	cfg := filepath.Join(dir, "policy.yml")
	uid := strconv.Itoa(os.Geteuid())
	policy := fmt.Sprintf("environment: lab\nmaintainers: [%q]\nusers: {%q: alice}\nactors: {alice: [{role: viewer, modules: [fabric]}]}\n", uid, uid)
	if err = os.WriteFile(cfg, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stop, err := startControl(t.Context(), path, store, cfg, 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	t.Setenv("NET_MCP_CONTROL_SOCKET", path)
	cmd := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runControl(t.Context(), args, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	var issued controlReply
	if err = json.Unmarshal([]byte(cmd("token", "issue", "--actor", "alice", "--module", "fabric", "--ttl", "2h")), &issued); err != nil || issued.Token == nil || issued.Secret == "" {
		t.Fatal("missing issued token")
	}
	if strings.Contains(cmd("token", "list"), issued.Secret) {
		t.Fatal("token list disclosed bearer")
	}
	var rotated controlReply
	if err = json.Unmarshal([]byte(cmd("token", "rotate", "--id", issued.Token.ID)), &rotated); err != nil || rotated.Token == nil || issued.Token.ID == rotated.Token.ID {
		t.Fatal("rotation failed")
	}
	if _, err = store.Authenticate(t.Context(), issued.Secret); !errors.Is(err, security.ErrDenied) {
		t.Fatal("old credential was accepted")
	}
	cmd("token", "revoke", "--id", rotated.Token.ID)
	if _, err = store.Authenticate(t.Context(), rotated.Secret); !errors.Is(err, security.ErrDenied) {
		t.Fatal("revoked credential was accepted")
	}
	export := cmd("audit", "export", "--limit", "1", "--until", time.Now().Add(time.Hour).Format(time.RFC3339))
	if strings.Contains(export, issued.Secret) || strings.Contains(export, rotated.Secret) || len(strings.Split(strings.TrimSpace(export), "\n")) < 3 {
		t.Fatal("unexpected audit export")
	}
	if !strings.Contains(cmd("audit", "show", "--id", "1"), "token.issue") {
		t.Fatal("missing audit event")
	}
	// Removing this peer from the policy must take effect on its next request.
	if err = os.WriteFile(cfg, []byte(strings.Replace(policy, "maintainers: ["+strconv.Quote(uid)+"]", "maintainers: []", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = runControl(t.Context(), []string{"token", "list"}, new(bytes.Buffer)); err == nil {
		t.Fatal("unbound peer retained control privileges")
	}
}

func TestControlConfirmationChecksScopeAndOwner(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "policy.yml")
	update := func(scope string) {
		t.Helper()
		yaml := fmt.Sprintf("environment: lab\nusers: {'20': alice, '21': bob}\nactors:\n  alice: [{role: admin, modules: [fabric], scope: [%q]}]\n  bob: [{role: admin, modules: [fabric]}]\n", scope)
		if err := os.WriteFile(policyPath, []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
	}
	update("id=leaf-a")
	db, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := controlServer{store: db, environment: "lab", policyPath: policyPath, confirmationTTL: 10 * time.Minute}
	tok, _, err := db.Issue(t.Context(), "maintainer", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	plan := security.Plan{Action: "deploy", Module: "fabric", Reference: strings.Repeat("a", 64), Digest: strings.Repeat("a", 64), Targets: []string{"leaf-a"}, Devices: []device.Device{{ID: "leaf-a"}}, Review: "approved fixture"}
	change, err := db.Prepare(t.Context(), tok, plan)
	if err != nil {
		t.Fatal(err)
	}
	review := controlRequest{Action: "change.review", ID: change.ID}
	if reply, err := srv.call(t.Context(), "21", review); err == nil || reply.Change != nil {
		t.Fatal("other peer saw the plan")
	}
	if reply, err := srv.call(t.Context(), "20", review); err != nil || reply.Change.Plan.Review != plan.Review {
		t.Fatal("owner cannot inspect plan", err)
	}
	approve := controlRequest{Action: "change.approve", ID: change.ID, Digest: strings.Repeat("b", 64)}
	if _, err := srv.call(t.Context(), "20", approve); err == nil {
		t.Fatal("wrong digest approved")
	}
	approve.Digest = plan.Digest
	update("id=leaf-b")
	if _, err := srv.call(t.Context(), "20", review); err == nil {
		t.Fatal("plan exposed after scope narrowing")
	}
	if _, err := srv.call(t.Context(), "20", approve); err == nil {
		t.Fatal("change approved outside current scope")
	}
	update("id=leaf-a")
	if _, err := srv.call(t.Context(), "20", approve); err != nil {
		t.Fatal(err)
	}
}
