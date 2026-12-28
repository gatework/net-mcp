package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func TestAmbiguousArgumentsRejectedBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"select":["site=west"],"select":["site=east"]}`,
		`{"select":["x"],"sel\u0065ct":["y"]}`,
		`{"arguments":{"site":"a","site":"b"}}`,
		`{"arguments":[{"x":true,"x":false}]}`,
		`{"select":["\ud800"]}`,
		`null`, `[]`, `{}{}`,
	} {
		var args map[string]any
		if decodeArguments([]byte(body), &args) || decodeControl([]byte(body), &args, "select", "arguments") {
			t.Errorf("accepted ambiguous payload %s", body)
		}
	}
	var args map[string]any
	if !decodeArguments([]byte(`{"select":["site=园区"]}`), &args) {
		t.Fatal("valid selector rejected")
	}
}

func resourceClient(t *testing.T, s *mcp.Server) *mcp.ClientSession {
	t.Helper()
	a, b := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func readDirectory(t *testing.T, c *mcp.ClientSession, domain string) []capability {
	t.Helper()
	uri := "gatework://capabilities/" + domain
	r, err := c.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: uri})
	if err != nil || len(r.Contents) != 1 || r.Contents[0].URI != uri || r.Contents[0].MIMEType != "application/json" {
		t.Fatalf("directory %v %v", r, err)
	}
	var doc struct {
		Schema, Module string
		Operations     []capability
	}
	if json.Unmarshal([]byte(r.Contents[0].Text), &doc) != nil || doc.Module != domain || doc.Schema != "gatework.capabilities.v1" {
		t.Fatal("invalid capability directory")
	}
	return doc.Operations
}

func sampleOperation(id, effect string) operator.Operation {
	return operator.Operation{ID: id, Effect: effect, InputSchema: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"select": map[string]string{"type": "string"}}}, OutputSchema: operator.ResultSchema(), Invoke: func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		return map[string]any{"schema": id + ".v1", "status": "ok", "result": nil, "issues": []any{}, "evidence": []any{}, "next_actions": []any{}}, ctx.Err()
	}}
}

func TestDirectoryFollowsProjectedCatalog(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors:\n  operator: [{role: admin, modules: [baseline]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	read := sampleOperation("baseline.collections", "read")
	extra := sampleOperation("baseline.model", "read")
	refresh := sampleOperation("baseline.refresh", "collect")
	reg, err := newCatalogRegistry([]operator.Operation{read, extra, refresh})
	if err != nil {
		t.Fatal(err)
	}
	m := Managed{module: "baseline", version: "test", registry: reg, access: map[string]access{
		read.ID: {"read", "environment"}, extra.ID: {"sensitive_read", "environment"}, refresh.ID: {"collect", "environment"},
	}, ceiling: map[string]bool{"read": true, "sensitive_read": true, "collect": true}}
	id := Identity{Policy: policy, Token: security.Token{Actor: "operator", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
	view := func() *mcp.Server {
		t.Helper()
		srv, err := m.View(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	full := readDirectory(t, resourceClient(t, view()), "baseline")
	if len(full) != 3 {
		t.Fatal(full)
	}
	id.Token.Limits.Permissions = []string{"read"}
	restricted := resourceClient(t, view())
	current := readDirectory(t, restricted, "suite")
	if len(current) != 1 || current[0].Operation != read.ID || len(current[0].Fingerprint) != 64 {
		t.Fatal("suite exposed another authorization view", current)
	}
	got := readDirectory(t, restricted, "baseline")
	if len(got) != 1 || got[0].Operation != read.ID || got[0].Permission != "read" {
		t.Fatal(got)
	}
	if _, err := restricted.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "gatework://capabilities/fabric"}); err == nil {
		t.Fatal("undisclosed module readable")
	}
	id.Token.Limits.Scope = []string{"site=west"}
	if view() != nil {
		t.Fatal("site reader received environment directory")
	}
}

func TestCompactDirectoryInvokesActualEntrypoint(t *testing.T) {
	t.Parallel()
	read := sampleOperation("unit.model", "read")
	other := sampleOperation("unit.refresh", "collect")
	server, err := NewCompact("test", []operator.Operation{other, read}, "")
	if err != nil {
		t.Fatal(err)
	}
	cs := resourceClient(t, server)
	got := readDirectory(t, cs, "unit")
	if len(got) != 1 || got[0].Tool != readTool || !slices.Equal(got[0].Inputs, []string{"select"}) {
		t.Fatal(got)
	}
	result, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: got[0].Tool, Arguments: map[string]any{"operation": got[0].Operation, "arguments": map[string]any{}}})
	if err != nil || result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, `"operation":"unit.model"`) {
		t.Fatal(result, err)
	}
}

func TestFailuresCarryTrustedRequestID(t *testing.T) {
	t.Parallel()
	ctx := term.WithRequestID(t.Context(), "audit-request")
	op := operator.Operation{ID: "demo.query"}
	for _, reply := range []*mcp.CallToolResult{validationFailure(ctx, op, operator.ErrArguments), failure(ctx, op.ID, "permission_denied"), failure(ctx, op.ID, "audit_unavailable")} {
		var doc struct {
			Request           string `json:"request_id"`
			Schema, Operation string
		}
		if !reply.IsError || json.Unmarshal([]byte(reply.Content[0].(*mcp.TextContent).Text), &doc) != nil || doc.Schema != term.OperationSchema || doc.Request != "audit-request" || doc.Operation != op.ID {
			t.Fatalf("request correlation lost: %+v", doc)
		}
	}
}

func TestMetadataIssueProjection(t *testing.T) {
	t.Parallel()
	op := operator.Operation{ID: "baseline.checks", InputSchema: map[string]any{
		"properties": map[string]any{"topic": map[string]any{"type": "array"}},
	}}
	for _, tt := range []struct {
		err                error
		code, want, reject string
	}{
		{term.WithIssue(operator.ErrArguments, term.Issue{Code: "invalid_arguments", Field: "topic", Reason: "unknown"}), "invalid_arguments", `"reason":"unknown"`, "private"},
		{term.WithIssue(operator.ErrArguments, term.Issue{Code: "invalid_arguments", Field: "private", Reason: "private"}), "invalid_arguments", `"reason":"constraint"`, "private"},
		{term.WithIssue(os.ErrInvalid, term.Issue{Code: "invalid_config", Field: "private", Reason: "private"}), "invalid_config", `"status":"invalid"`, "private"},
	} {
		reply, code := managedResult(t.Context(), op, nil, nil, tt.err, nil, nil)
		body, err := json.Marshal(reply.StructuredContent)
		if err != nil || !reply.IsError || code != tt.code || !strings.Contains(string(body), tt.want) || strings.Contains(string(body), tt.reject) {
			t.Fatalf("diagnostic %s = %s, err = %v", code, body, err)
		}
	}
}
