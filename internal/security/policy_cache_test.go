package security_test

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
)

func TestPolicyCacheChecksContentTrustAndScope(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, filepath.Join(dir, "state.sqlite"))
	path := filepath.Join(dir, "policy.yml")
	west := "environment: lab\nactors: {alice: [{role: admin, modules: [fabric], scope: [site=west]}]}\n"
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(west)
	first, err := store.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	same, err := store.LoadPolicy(path)
	if err != nil || first != same {
		t.Fatal("identical policy was not reused", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	write(strings.ReplaceAll(west, "west", "east"))
	if err = os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	next, err := store.LoadPolicy(path)
	if err != nil || next == first {
		t.Fatal("same-size rewrite missed", err)
	}
	token := security.Token{Actor: "alice", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}
	deviceAtWest := []device.Device{{ID: "edge", Site: "west"}}
	if !first.Permits(token, "fabric", "deploy", deviceAtWest) || next.Permits(token, "fabric", "deploy", deviceAtWest) {
		t.Fatal("selector leaked across policy generations")
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if p, err := store.LoadPolicy(path); err == nil || p != nil {
		t.Fatal("unsafe identical content returned cached policy")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	write("invalid: true\n")
	if p, err := store.LoadPolicy(path); err == nil || p != nil {
		t.Fatal("returned last good policy during invalid reload")
	}
	write(west)
	if _, err := store.LoadPolicy(path); err != nil {
		t.Fatal("valid policy failed to recover", err)
	}
}

func TestAuditRetentionCrossesBatchesAndPreservesPending(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store := openStore(t, path)
	token, _ := issue(t, store, "alice", security.Limits{})
	plan := security.Plan{Module: "fabric", Action: "deploy", Reference: "ref", Digest: strings.Repeat("a", 64), Review: "reviewed", Targets: []string{"edge"}}
	change, err := store.Prepare(ctx, token, plan)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `WITH RECURSIVE number(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM number WHERE n<525)
INSERT INTO events(stamp,request_id,actor,subject,token_id,module,operation,decision,code,change_id,device,receipt,duration_ms)
SELECT 1,'','alice','','','fabric','test','ok','',CASE WHEN n%101=0 THEN ? ELSE '' END,'','',0 FROM number`, change.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Prune(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE operation='test' AND change_id=?", change.ID).Scan(&count); err != nil || count != 5 {
		t.Fatal("protected", count, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE operation='test' AND change_id=''").Scan(&count); err != nil || count != 0 {
		t.Fatal("expired", count, err)
	}
}

func BenchmarkPolicyReload(b *testing.B) {
	dir := b.TempDir()
	var yaml strings.Builder
	yaml.WriteString("environment: lab\nactors:\n")
	for i := range 1000 {
		fmt.Fprintf(&yaml, "  u%04d: [{role: viewer, modules: [fabric, netops], scope: [site=west]}]\n", i)
	}
	path := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(path, []byte(yaml.String()), 0600); err != nil {
		b.Fatal(err)
	}
	store, err := security.Open(b.Context(), filepath.Join(dir, "state.sqlite"), "lab")
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	if _, err = store.LoadPolicy(path); err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		load func(string) (*security.Policy, error)
	}{
		{"compile", security.LoadPolicy}, {"unchanged", store.LoadPolicy},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := tc.load(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
