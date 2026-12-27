package security_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
)

func TestAbandonedClaimRepair(t *testing.T) {
	t.Parallel()
	ctx := security.WithRequestID(t.Context(), "original")
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store := openStore(t, path)
	tok, _ := issue(t, store, "alice", security.Limits{})
	other, _ := issue(t, store, "alice", security.Limits{})
	prepare := func(digest string) security.Change {
		t.Helper()
		p := security.Plan{Module: "netops", Action: "deploy", Reference: digest, Digest: strings.Repeat(digest, 64), Review: "test", Targets: []string{"lab"}}
		c, err := store.Prepare(ctx, tok, p)
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Approve(ctx, c.ID, tok.Actor, "42", p.Digest, time.Minute); err != nil {
			t.Fatal(err)
		}
		return c
	}
	c, next := prepare("a"), prepare("b")
	if _, won, err := store.Claim(ctx, tok, c.ID, c.Plan); !won || err != nil {
		t.Fatal(err)
	}
	if err := store.AttachReceipt(ctx, c.ID, "receipt"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InterruptClaim(ctx, other, c.ID, c.Plan); !errors.Is(err, security.ErrDenied) {
		t.Fatal("repaired with wrong owner", err)
	}
	if _, err := store.InterruptClaim(ctx, tok, c.ID, next.Plan); !errors.Is(err, security.ErrDenied) {
		t.Fatal("repaired with wrong digest", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(ctx, "CREATE TRIGGER fail_audit BEFORE INSERT ON events WHEN NEW.operation='change.result' BEGIN SELECT RAISE(ABORT,'test failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.InterruptClaim(ctx, tok, c.ID, c.Plan); err == nil {
		t.Fatal("missing audit failure")
	}
	if _, won, err := store.Claim(ctx, tok, next.ID, next.Plan); won || err == nil {
		t.Fatal("admitted another write with unresolved journal")
	}
	if _, err = db.ExecContext(ctx, "DROP TRIGGER fail_audit"); err != nil {
		t.Fatal(err)
	}
	got, err := store.Change(security.WithRequestID(ctx, "later"), c.ID)
	if err != nil || got.Status != "unconfirmed" || got.Receipt != "receipt" {
		t.Fatalf("repair failed: %s %v", got.Status, err)
	}
	if _, won, err := store.Claim(ctx, tok, c.ID, c.Plan); err != nil || won {
		t.Fatal("replayed original claim", err)
	}
	if _, won, err := store.Claim(ctx, tok, next.ID, next.Plan); err != nil || !won {
		t.Fatal("did not recover", err)
	}
	if err = store.AttachReceipt(ctx, next.ID, "verified"); err != nil {
		t.Fatal(err)
	}
	if err = store.Finish(ctx, next.ID, "completed", "verified"); err != nil {
		t.Fatal(err)
	}
	got, err = store.InterruptClaim(ctx, tok, next.ID, next.Plan)
	if err != nil || got.Status != "completed" || got.Receipt != "verified" {
		t.Fatal("late repair overwrote outcome", err)
	}
	events, err := store.Events(ctx, security.Filter{ChangeID: c.ID})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range events {
		if e.Operation == "change.result" && e.RequestID == "original" && e.Receipt == "receipt" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("got %d repair events", count)
	}
}
