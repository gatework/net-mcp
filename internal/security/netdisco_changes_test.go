package security_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
)

func TestNetdiscoLegacyManagementApproval(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store := openStore(t, path)
	token, _ := issue(t, store, "alice", security.Limits{})
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, review := range []string{
		`{"operation":"token_issue","input":{"username":"sensor","request_id":"old"}}`,
		`{"version":1,"operation":"token_issue"}`,
		`{"version":1,"operation":"token_issue","effective_acl":null}`,
		`{"version":1,"operation":"token_revoke","effective_acl":"sensor_hosts"}`,
		`{"version":2,"operation":"token_issue","effective_acl":"sensor_hosts"}`,
	} {
		sum := sha256.Sum256([]byte(review))
		digest := hex.EncodeToString(sum[:])
		p := security.Plan{Module: "netdisco", Action: "token_issue", Reference: digest[:32], Targets: []string{"user:sensor"}, Digest: digest, Review: review}
		if _, err := store.Prepare(ctx, token, p); err == nil {
			t.Fatalf("prepared unsafe management review %q", review)
		}
		// Simulate a pending row saved by a previous gateway release.
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(ctx, `INSERT INTO changes(id,token,actor,module,digest,action,plan,status)
VALUES(?,?,?,?,?,?,?,'pending')`, p.Reference, token.ID, token.Actor, p.Module, digest, p.Action, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Approve(ctx, p.Reference, token.Actor, "42", digest, time.Minute); !errors.Is(err, security.ErrDenied) {
			t.Errorf("approved unsafe review %q: %v", review, err)
		}
		// A row already approved before the upgrade must also be unusable.
		_, err = db.ExecContext(ctx, "UPDATE changes SET status='approved',expires=? WHERE id=?", time.Now().Add(time.Minute).UnixMilli(), p.Reference)
		if err != nil {
			t.Fatal(err)
		}
		if _, won, err := store.Claim(ctx, token, p.Reference, p); won || err == nil {
			t.Errorf("claimed unsafe review %q: %v", review, err)
		}
	}
}

func TestNetdiscoLegacyDiscovery(t *testing.T) {
	ctx := t.Context()
	store := openStore(t, filepath.Join(t.TempDir(), "state.sqlite"))
	token, _ := issue(t, store, "alice", security.Limits{})
	p := security.Plan{
		Module: "netdisco", Action: "discover", Reference: "original", Digest: strings.Repeat("a", 64),
		Review: "Legacy discovery plan", Targets: []string{"edge"}, Devices: []device.Device{{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}},
	}
	c, err := store.Prepare(ctx, token, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(ctx, c.ID, token.Actor, "42", p.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, won, err := store.Claim(ctx, token, c.ID, p); !won || err != nil {
		t.Fatal("expected legacy discovery claim", err)
	}
	if err := store.AttachReceipt(ctx, c.ID, "receipt"); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishDeletion(ctx, c.ID, "receipt", 0); !errors.Is(err, security.ErrDenied) {
		t.Fatal("discovery accepted deletion evidence", err)
	}
	if err := store.Finish(ctx, c.ID, "accepted", "receipt"); err != nil {
		t.Fatal(err)
	}
}
