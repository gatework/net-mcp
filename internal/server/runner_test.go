package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func TestRunnerOutcomesAcrossTransports(t *testing.T) {
	t.Parallel()
	statuses := []string{"failed", "partial", "denied", "interrupted", "needs_review", "requires_operator", "ok"}
	for _, transport := range []string{"stdio", "compact", "managed"} {
		for _, plain := range []bool{false, true} {
			var calls atomic.Int32
			run := func(_ context.Context, _ []string, dst, _ io.Writer) int {
				if plain {
					dst = struct{ io.Writer }{dst}
				}
				status := statuses[int(calls.Add(1))-1]
				if err := term.WriteOutcome(dst, runnerDocument(status)); err != nil {
					return term.ExitError
				}
				return term.ExitStatus(status)
			}
			client := runnerClient(t, transport, run)
			name, args := "wireless_refresh", map[string]any{"select": []string{"id=ac"}}
			if transport == "compact" {
				name, args = runTool, map[string]any{"operation": "wireless.refresh", "arguments": args}
			}
			for _, status := range statuses {
				reply, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
				if err != nil {
					t.Fatal(err)
				}
				doc, ok := reply.StructuredContent.(map[string]any)
				want := runnerDocument(status)
				request, _ := doc["request_id"].(string)
				want["request_id"], want["operation"] = request, "wireless.refresh"
				// Compare the same wire shape, including optional paging,
				// public next steps and an explicit JSON null result.
				raw, _ := json.Marshal(want)
				var expected map[string]any
				if err := json.Unmarshal(raw, &expected); err != nil {
					t.Fatal(err)
				}
				failed := status == "failed" || status == "interrupted" || status == "denied"
				if !ok || request == "" || request == "inner" || !reflect.DeepEqual(doc, expected) || reply.IsError != failed {
					t.Fatalf("%s plain=%t %s error=%t: %v want %v", transport, plain, status, reply.IsError, doc, expected)
				}
			}
		}
	}
}

func runnerDocument(status string) map[string]any {
	return term.OperationDocument("inner.read", "inner", map[string]any{
		"schema": "inner.read.v2", "status": status, "result": nil,
		"issues":       []any{map[string]any{"code": "fixture"}},
		"evidence":     []any{map[string]any{"source": "stored"}},
		"pagination":   map[string]any{"next_offset": 24},
		"next_actions": []any{map[string]any{"operation": "wireless.refresh", "arguments": map[string]any{"select": []string{"ip=192.0.2.31"}}}},
	})
}

func runnerClient(t *testing.T, transport string, run operator.Runner) *mcp.ClientSession {
	t.Helper()
	root := &cobra.Command{Use: "wireless"}
	refresh := &cobra.Command{Use: "refresh", Run: func(*cobra.Command, []string) {}}
	refresh.Flags().StringArray("select", nil, "fixture selection")
	root.AddCommand(refresh)
	ops := operator.Catalog(root, run, []operator.Route{{Path: "refresh", Effect: "collect"}})
	ops = operator.DeclareAccess(ops, []operator.AccessGroup{{Effect: "collect", Permission: "collect", Scope: "environment", Names: "refresh"}})
	if transport == "managed" {
		session, _ := managedIsolationClient(t, ops, slog.New(slog.DiscardHandler))
		return session
	}
	create := New
	if transport == "compact" {
		create = NewCompact
	}
	srv, err := create("test", ops, "collect")
	if err != nil {
		t.Fatal(err)
	}
	return resourceClient(t, srv)
}
