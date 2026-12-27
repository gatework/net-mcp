package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestAuditFailureKeepsCommittedOutcome(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"saved", "committed"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			doc := map[string]any{"schema": "gatework.operation.v2", "status": "ok", "operation": "fabric.assign.save", "result": map[string]any{field: true, "plan_id": "fixed"}, "issues": []any{}}
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			r := auditDeliveryFailure(t.Context(), "fabric.assign.save", response(body, false))
			got := string(r.StructuredContent.(json.RawMessage))
			if !r.IsError || !strings.Contains(got, "fixed") || !strings.Contains(got, "audit_unavailable") || !strings.Contains(got, "do_not_retry") {
				t.Fatal(got)
			}
			r = auditDeliveryFailure(t.Context(), "fabric.assign.save", response([]byte("{\"result\":{\"saved\":false,\"plan_id\":\"private\"}}"), true))
			if strings.Contains(string(r.StructuredContent.(json.RawMessage)), "private") {
				t.Fatal("uncommitted data leaked")
			}
		})
	}
}

// Break only the second audit write, after the provider has committed. A
// failed initial write must still block the provider altogether.
func TestManagedSaveAuditBoundaries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(policyPath, []byte("environment: lab\nactors:\n  writer: [{role: admin, modules: [fabric], permissions: [read,plan,save], fields: [ip,mac,hostname,interface_description]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "security.sqlite")
	store, err := security.Open(t.Context(), dbPath, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy, err := store.LoadPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(t.Context(), "maintainer", "writer", security.Limits{Fields: operator.IdentityFields()}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: policy, Token: token, RequestID: "save-audit"}
	ctx := WithIdentity(t.Context(), id)
	calls := 0
	op := sampleOperation("fabric.assign.save", "plan+save")
	op.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		calls++
		return map[string]any{
			"schema": "fabric.assign.save.v1", "status": "ok",
			"result": map[string]any{"committed": true, "revision": "immutable"},
			"issues": []any{}, "next_actions": []any{}, "evidence": []any{},
		}, ctx.Err()
	}
	ops := operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{{
		Effect: "plan+save", Permission: "plan+save", Scope: "environment", Names: "assign.save",
	}})
	m, err := NewManaged("fabric", "test", "", policyPath, ops, map[string]bool{"ip": true, "mac": true, "hostname": true, "interface_description": true, "read": true, "plan": true, "save": true}, store, slog.Default(), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, phase := range []string{"finished", "started"} {
		_, err := db.ExecContext(ctx, "CREATE TRIGGER deny_"+phase+" BEFORE INSERT ON events WHEN NEW.decision='"+phase+"' BEGIN SELECT RAISE(ABORT,'audit stopped'); END")
		if err != nil {
			t.Fatal(err)
		}
		reply, err := m.call(ctx, ops[0], &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: json.RawMessage("{}")}}, ops)
		if err != nil || !reply.IsError || calls != 1 {
			t.Fatalf("%s: reply %v calls %d error %v", phase, reply, calls, err)
		}
		text := reply.Content[0].(*mcp.TextContent).Text
		if !strings.Contains(text, "audit_unavailable") || strings.Contains(text, "immutable") != (phase == "finished") {
			t.Fatalf("%s: %s", phase, text)
		}
	}
}
