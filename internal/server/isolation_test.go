package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestOperationIsolationWaitsForCommitAfterCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		commit := make(chan struct{})
		op := sampleOperation("fixture.refresh", "collect")
		success := op.Invoke
		op.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			cancel()
			<-commit
			return success(context.WithoutCancel(ctx), args)
		}
		registry, err := newCatalogRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		handler := stdioHandler(registry, op, operator.Grants{"collect": true})
		var reply *mcp.CallToolResult
		done := make(chan struct{})
		go func() {
			defer close(done)
			reply, err = handler(ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{}})
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("returned before the provider finished")
		default:
		}
		close(commit)
		<-done
		if err != nil || reply == nil || reply.IsError {
			t.Fatalf("lost committed result: %+v %v", reply, err)
		}
	})
}

func TestOperationIsolation(t *testing.T) {
	t.Parallel()
	for _, transport := range []string{"stdio", "managed"} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			var calls, cleaned atomic.Int32
			op := sampleOperation("wireless.refresh", "collect")
			op.InputSchema["properties"] = map[string]any{"select": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}
			op.InputSchema["required"] = []string{"select"}
			success := op.Invoke
			op.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				defer cleaned.Add(1)
				switch calls.Add(1) {
				case 1:
					panic("PRIVATE")
				case 2:
					runtime.Goexit()
				case 3:
					return nil, context.Canceled
				}
				return success(ctx, args)
			}
			ops := operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{
				{Effect: "collect", Permission: "collect", Scope: "environment", Names: "refresh"},
			})
			var client *mcp.ClientSession
			var store *security.Store
			if transport == "managed" {
				client, store = managedIsolationClient(t, ops, logger)
			} else {
				srv, err := New("test", ops, "collect")
				if err != nil {
					t.Fatal(err)
				}
				LogStdio(t.Context(), srv, logger, ops)
				client = resourceClient(t, srv)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			want := []string{"operation_failed", "operation_failed", "interrupted", "ok"}
			for i, code := range want {
				r, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "wireless_refresh", Arguments: map[string]any{"select": []string{"id=ac"}}})
				if err != nil {
					t.Fatal(err)
				}
				wire, err := json.Marshal(r)
				if err != nil || r.IsError != (code != "ok") || !bytes.Contains(wire, []byte(`"`+code+`"`)) || bytes.Contains(wire, []byte("PRIVATE")) {
					t.Fatalf("call %d: %s (%v)", i, wire, err)
				}
				if int(calls.Load()) != i+1 || int(cleaned.Load()) != i+1 {
					t.Fatalf("call %d: calls=%d cleanups=%d", i, calls.Load(), cleaned.Load())
				}
			}
			got := logs.String()
			if strings.Contains(got, "PRIVATE") || strings.Count(got, `"started"`) != len(want) || strings.Count(got, `"finished"`) != len(want) {
				t.Fatalf("unexpected operation logs: %s", got)
			}
			if store == nil {
				return
			}
			events, err := store.Events(ctx, security.Filter{Actor: "alice"})
			if err != nil || len(events) != len(want)*2 {
				t.Fatalf("audit: %+v %v", events, err)
			}
			for i, code := range want {
				start, end := events[i*2], events[i*2+1]
				if start.Decision != "started" || end.Decision != "finished" || end.Code != code ||
					start.Operation != op.ID || end.Operation != op.ID || start.RequestID == "" || start.RequestID != end.RequestID {
					t.Fatalf("audit %d: %+v %+v", i, start, end)
				}
			}
		})
	}
}

func refreshInventory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	if err := os.WriteFile(path, []byte("devices:\n- {id: ac, name: ac-controller, mgmt: 192.0.2.31, platform: h3c_wireless}\n- {id: PRIVATE, mgmt: 192.0.2.32, platform: h3c_wireless}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func managedIsolationClient(t *testing.T, ops []operator.Operation, logger *slog.Logger) (*mcp.ClientSession, *security.Store) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [wireless]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	token, _, err := store.Issue(t.Context(), "maintainer", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManaged("wireless", "test", refreshInventory(t), path, ops, map[string]bool{"collect": true}, store, logger, NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	BindCatalogs(map[string]*Managed{"/mcp/wireless": m}, "lab", ops)
	id := Identity{Policy: policy, Token: token, RequestID: "test"}
	srv, err := m.View(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: true, PropagateRequestCancellation: true,
	})
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	}))
	t.Cleanup(httpServer.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, store
}
