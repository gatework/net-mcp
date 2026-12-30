package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestPatrolVisibility(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte(`environment: lab
actors:
  partial: [{role: viewer, modules: [netops, wireless], scope: [site=west]}]
  limited: [{role: viewer, modules: [netops, swtele], scope: [site=west]}]
  reader: [{role: viewer, modules: [netops, baseline]}]
  duty: [{role: admin, modules: [netops, baseline, swtele]}]
  none: [{role: admin, modules: [netops]}]
`), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	op := operator.Operation{ID: overviewID, Effect: "read"}
	m := Managed{module: "netops", ceiling: map[string]bool{"read": true, "sensitive_read": true}, access: map[string]access{op.ID: {Permission: "read", Scope: "patrol_sources"}}}
	for _, actor := range []string{"partial", "limited", "reader", "duty", "none"} {
		id := Identity{Policy: policy, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
		if m.visible(id, op) != (actor == "partial" || actor == "duty") {
			t.Errorf("unexpected availability for %s", actor)
		}
		key := policy.CatalogAccess(id.Token)
		if m.patrolAllowed(key, "wireless") != (actor == "partial") || m.patrolAllowed(key, "baseline") != (actor == "duty") || m.patrolAllowed(key, "swtele") != (actor == "duty") || m.patrolAllowed(key, "fabric") {
			t.Errorf("incorrect source for %s", actor)
		}
	}
}
