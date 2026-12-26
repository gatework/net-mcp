package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops-cli/suite"
)

// Share connection admission across all endpoints, but never carry output
// consumption across requests. The SDK may detach the transport deadline.
func serviceLimits() mcp.Middleware {
	var limits suite.ServiceLimits
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			ctx, cancel, err := limits.Request(ctx)
			if err != nil {
				return nil, err
			}
			defer cancel()
			return next(ctx, method, req)
		}
	}
}
