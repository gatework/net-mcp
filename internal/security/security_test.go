package security_test

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
)

func openStore(t *testing.T, path string) *security.Store {
	t.Helper()
	s, err := security.Open(t.Context(), path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}
func issue(t *testing.T, s *security.Store, actor string, l security.Limits) (security.Token, string) {
	t.Helper()
	token, key, err := s.Issue(t.Context(), "501", actor, l, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token, key
}

func TestPolicyAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security.sqlite")
	store := openStore(t, path)
	policy := `environment: lab
maintainers: ["501"]
users: {"502": alice}
actors:
  alice:
    - role: viewer
      modules: [fabric, netops]
      scope: [site=west]
    - role: admin
      modules: [netops]
      scope: [site=east]
`
	file := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(file, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	issued, secret := issue(t, store, "alice", security.Limits{Scope: []string{"id=switch"}, Permissions: []string{"read", "online_read", "deploy"}})
	token, err := store.Authenticate(t.Context(), secret)
	if err != nil || token.ID != issued.ID {
		t.Fatal(token.ID, err)
	}
	west := []device.Device{{ID: "switch", Site: "west"}}
	east := []device.Device{{ID: "switch", Site: "east"}}
	if !p.Permits(token, "fabric", "online_read", west) || !p.Permits(token, "netops", "deploy", east) {
		t.Fatal("explicit read and deployment refused")
	}
	if p.Permits(token, "fabric", "deploy", west) || p.Permits(token, "netops", "deploy", west) || p.Permits(token, "netops", "read", nil) || p.Permits(token, "netops", "deploy", []device.Device{{ID: "another", Site: "east"}}) {
		t.Fatal("module, permission and target were not checked together")
	}
	id, replacement, err := store.Rotate(t.Context(), "501", issued.ID, time.Hour)
	if err != nil || replacement == secret || id.ID == issued.ID {
		t.Fatal("rotation", err)
	}
	if _, err = store.Authenticate(t.Context(), secret); !errors.Is(err, security.ErrDenied) {
		t.Fatal("rotated token worked", err)
	}
	if err = store.Revoke(t.Context(), "501", id.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Authenticate(t.Context(), replacement); !errors.Is(err, security.ErrDenied) {
		t.Fatal("revoked token worked", err)
	}
	if _, err = security.Open(t.Context(), path, "other"); err == nil {
		t.Fatal("cross-environment database accepted")
	}
}

func TestDurableOneTimeApproval(t *testing.T) {
	ctx := security.WithRequestID(t.Context(), "test-request")
	path := filepath.Join(t.TempDir(), "security.sqlite")
	s := openStore(t, path)
	peer := openStore(t, path)
	token, _ := issue(t, s, "alice", security.Limits{})
	other, _ := issue(t, s, "alice", security.Limits{})
	p := security.Plan{Module: "fabric", Action: "deploy", Reference: "r1", Digest: strings.Repeat("a", 64), Review: "Reviewed change", Targets: []string{"edge"}}
	c, err := s.Prepare(ctx, token, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, won, err := s.Claim(ctx, token, c.ID, p); won || !errors.Is(err, security.ErrDenied) {
		t.Fatal("unapproved claim", err)
	}
	if err := s.Approve(ctx, c.ID, "bob", "42", p.Digest, time.Minute); !errors.Is(err, security.ErrDenied) {
		t.Fatal("another actor approved", err)
	}
	if err := s.Approve(ctx, c.ID, token.Actor, "42", p.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, won, err := s.Claim(ctx, other, c.ID, p); won || !errors.Is(err, security.ErrDenied) {
		t.Fatal("another token claimed", err)
	}
	moved := p
	moved.Targets = []string{"core"}
	if _, won, err := s.Claim(ctx, token, c.ID, moved); won || !errors.Is(err, security.ErrDenied) {
		t.Fatal("target set changed after review", err)
	}
	var count atomic.Int32
	done := make(chan error, 8)
	for i := range cap(done) {
		go func() {
			selected := s
			if i%2 != 0 {
				selected = peer
			}
			_, won, err := selected.Claim(ctx, token, c.ID, p)
			if won {
				count.Add(1)
			}
			done <- err
		}()
	}
	for range cap(done) {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if count.Load() != 1 {
		t.Fatalf("execution claimed %d times", count.Load())
	}
	if err := s.AttachReceipt(ctx, c.ID, "native-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.AttachReceipt(ctx, c.ID, "native-2"); !errors.Is(err, security.ErrDenied) {
		t.Fatal("receipt changed", err)
	}
	if err := s.Finish(ctx, c.ID, "unconfirmed", ""); err != nil {
		t.Fatal(err)
	}
	got, won, err := peer.Claim(ctx, token, c.ID, p)
	if err != nil || won || got.Status != "unconfirmed" || got.Receipt != "native-1" {
		t.Fatal("replay", got, won, err)
	}
	events, err := peer.Events(ctx, security.Filter{ChangeID: c.ID, Device: "edge"})
	if err != nil || len(events) != 5 {
		t.Fatal("audit", events, err)
	}
	if events[0].RequestID != "test-request" {
		t.Fatal("missing request correlation", events[0])
	}
}

func TestRecoveredClaimCannotReplay(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "security.sqlite")
	s := openStore(t, path)
	holder, err := s.ServeLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := issue(t, s, "alice", security.Limits{})
	p := security.Plan{Module: "fabric", Action: "deploy", Reference: "r", Digest: strings.Repeat("a", 64), Review: "reviewed", Targets: []string{"edge"}}
	c, err := s.Prepare(ctx, token, p)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Approve(ctx, c.ID, "alice", "42", p.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, won, err := s.Claim(ctx, token, c.ID, p); err != nil || !won {
		t.Fatal(won, err)
	}
	if err = s.AttachReceipt(ctx, c.ID, "native"); err != nil {
		t.Fatal(err)
	}
	if err = holder.Close(); err != nil {
		t.Fatal(err)
	}
	next := openStore(t, path)
	newLease, err := next.ServeLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer newLease.Close()
	got, err := next.Receipt(ctx, "fabric", "native")
	if err != nil || got.ID != c.ID || got.Status != "unconfirmed" {
		t.Fatal(got, err)
	}
	if _, err = next.Receipt(ctx, "netops", "native"); !errors.Is(err, security.ErrDenied) {
		t.Fatal("foreign receipt", err)
	}
	if _, won, err := next.Claim(ctx, token, c.ID, p); won || err != nil {
		t.Fatal("recovery released a claim", err)
	}
}

func TestGrantPermissionCeiling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yml")
	yaml := "environment: lab\nactors: {alice: [{role: viewer, modules: [fabric], permissions: [deploy]}]}\n"
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := security.LoadPolicy(path); err == nil {
		t.Fatal("viewer policy allowed escalation")
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(yaml, "viewer", "admin")), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	tok := security.Token{Actor: "alice", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}
	if !p.Has(tok, "fabric", "deploy") || p.Has(tok, "fabric", "rollback") {
		t.Fatal("admin capability restriction ignored")
	}
}

func TestExecutionClaimRequiresDurableAudit(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store := openStore(t, path)
	token, _ := issue(t, store, "alice", security.Limits{})
	plan := security.Plan{Module: "fabric", Action: "deploy", Reference: "r",
		Digest: strings.Repeat("b", 64), Review: "reviewed change", Targets: []string{"edge"}}
	change, err := store.Prepare(ctx, token, plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(ctx, change.ID, token.Actor, "42", plan.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(ctx, "CREATE TRIGGER stop_audit BEFORE INSERT ON events BEGIN SELECT RAISE(FAIL,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := store.Claim(ctx, token, change.ID, plan); err == nil || claimed {
		t.Fatal("claimed work with an unavailable audit", claimed, err)
	}
	if _, err = db.ExecContext(ctx, "DROP TRIGGER stop_audit"); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := store.Claim(ctx, token, change.ID, plan); err != nil || !claimed {
		t.Fatal("audit recovery lost the approved change", claimed, err)
	}
}
