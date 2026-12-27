package server_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops/v2/operator"
)

func TestDeniedOperationCannotDispatch(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	var ops []operator.Operation
	for _, effect := range []string{"collect", "watch", "plan", "verify", "operator_cli"} {
		op := operator.Operation{
			ID: "device." + effect, Effect: effect, Route: []string{"device", effect},
			InputSchema:  map[string]any{"type": "object", "additionalProperties": false},
			OutputSchema: operator.ResultSchema(),
			Invoke: func(context.Context, map[string]any) (map[string]any, error) {
				calls.Add(1)
				return nil, nil
			},
		}
		ops = append(ops, op)
	}
	srv, err := server.New("test", ops, "")
	if err != nil {
		t.Fatal(err)
	}
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	session, err := srv.Connect(t.Context(), serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for _, op := range ops {
		r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "device_" + op.Effect, Arguments: map[string]any{}})
		if op.Effect != "operator_cli" {
			if err == nil && !r.IsError {
				t.Fatalf("withheld operation %s accepted", op.ID)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		doc := r.StructuredContent.(map[string]any)
		if op.Effect == "operator_cli" {
			if r.IsError || doc["status"] != "requires_operator" {
				t.Fatal(doc)
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("%d calls reached provider", calls.Load())
	}
}

func TestOpenInputCannotRegister(t *testing.T) {
	t.Parallel()
	op := operator.Operation{ID: "device.inspect", Effect: "operator_cli", Route: []string{"device", "inspect"},
		InputSchema: map[string]any{"type": "object"}, OutputSchema: operator.ResultSchema()}
	if _, err := server.New("test", []operator.Operation{op}, ""); err == nil {
		t.Fatal("registered open-ended argument schema")
	}
}

func TestCompositeEffectRequiresEveryGrant(t *testing.T) {
	t.Parallel()
	for _, grants := range []string{"", "plan", "verify", "collect,plan", "verify,plan"} {
		t.Run(grants, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			op := operator.Operation{
				ID: "device.rollback", Effect: "verify+plan",
				InputSchema: map[string]any{"type": "object", "additionalProperties": false}, OutputSchema: operator.ResultSchema(),
			}
			op.Invoke = func(context.Context, map[string]any) (map[string]any, error) {
				calls.Add(1)
				return map[string]any{"schema": "device.rollback.v1", "status": "ok", "result": nil, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
			}
			srv, err := server.New("test", []operator.Operation{op}, grants)
			if err != nil {
				t.Fatal(err)
			}
			ct, st := mcp.NewInMemoryTransports()
			service, err := srv.Connect(t.Context(), st, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), ct, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			tools, err := client.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			permitted := grants == "verify,plan"
			if !permitted {
				if len(tools.Tools) != 0 {
					t.Fatal("ungranted operation visible")
				}
				got, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "device_rollback"})
				if (err == nil && !got.IsError) || calls.Load() != 0 {
					t.Fatal("ungranted operation invoked")
				}
				return
			}
			if len(tools.Tools) != 1 {
				t.Fatal("granted operation missing")
			}
			tool := tools.Tools[0]
			if tool.Meta["gatework.dev/allowed"] != permitted || tool.Meta["gatework.dev/effect"] != "verify+plan" || tool.Annotations.ReadOnlyHint {
				t.Fatal(tool)
			}
			got, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "device_rollback"})
			if err != nil {
				t.Fatal(err)
			}
			if got.IsError == permitted || (calls.Load() == 1) != permitted {
				t.Fatalf("grants %q, isError=%v, provider calls=%d", grants, got.IsError, calls.Load())
			}
		})
	}
}
