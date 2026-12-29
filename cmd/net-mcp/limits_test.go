package main

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/budget"
)

func TestServiceLimits(t *testing.T) {
	_, mw := serviceLimits()
	handle := mw(func(ctx context.Context, method string, _ mcp.Request) (mcp.Result, error) {
		b := budget.FromContext(ctx)
		d, ok := ctx.Deadline()
		if method == "tools/call" {
			if b == nil || b.ResultRemaining() != 32<<20 || !ok || time.Until(d) > 5*time.Minute {
				t.Fatal("missing or reused allowance")
			}
			return nil, b.ChargeResult(32 << 20)
		}
		if b != nil {
			t.Fatal("discovery charged to a tool")
		}
		return nil, nil
	})
	for _, method := range []string{"tools/call", "tools/list", "tools/call"} {
		if _, err := handle(t.Context(), method, nil); err != nil {
			t.Fatal(err)
		}
	}
}
