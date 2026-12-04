package main

import (
	"context"

	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type httpRequestContextKey struct{}

// Stateless calls have no response stream to resume after a disconnect.
// The SDK detaches pre-2026-07-28 handler cancellation but keeps context values.
func cancelWithHTTPRequest(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		request, ok := ctx.Value(httpRequestContextKey{}).(context.Context)
		if !ok || method != "tools/call" {
			return next(ctx, method, req)
		}
		if err := request.Err(); err != nil {
			return nil, err
		}
		call, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(request, cancel) //nolint:contextcheck // Observe the original HTTP disconnect alongside MCP cancellation.
		defer stop()
		defer cancel()
		return next(call, method, req)
	}
}

func servesWatch(endpoint string) bool {
	return endpoint == wirelessEndpoint || endpoint == swteleEndpoint
}

// Native MCP clients omit Origin. A browser must supply the same origin as
// the listener. Forwarded headers are never a source of authority.
func validOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	u, err := url.Parse(origins[0])
	return err == nil && u.Scheme == scheme && strings.EqualFold(u.Host, r.Host) &&
		u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
