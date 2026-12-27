package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHTTPClientCancellationReachesOperation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ version, endpoint, tool string }{
		{"2025-11-25", swteleEndpoint, "swtele_refresh"},
		{"2026-07-28", swteleEndpoint, "swtele_refresh"},
		{"2025-11-25", wirelessEndpoint, "wireless_watch"},
		{"2026-07-28", wirelessEndpoint, "wireless_watch"},
		{"2026-07-28", firemonEndpoint, "firemon_collect"},
	} {
		t.Run(tc.tool+"/"+tc.version, func(t *testing.T) {
			t.Parallel()
			checkHTTPClientCancellation(t, tc.version, tc.endpoint, tc.tool)
		})
	}
}

func checkHTTPClientCancellation(t *testing.T, version, endpoint, tool string) {
	t.Helper()
	ctx, timeout := context.WithTimeout(t.Context(), 10*time.Second)
	defer timeout()
	started, stopped, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	service := mcp.NewServer(&mcp.Implementation{Name: "cancellation-test", Version: "test"}, nil)
	service.AddTool(&mcp.Tool{Name: tool, InputSchema: map[string]string{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			close(started)
			select {
			case <-ctx.Done():
				close(stopped)
				return nil, ctx.Err()
			case <-release:
				return &mcp.CallToolResult{}, nil
			}
		})
	httpServer := httptest.NewServer(moduleHandler(map[string]*mcp.Server{endpoint: service}, "test-token"))
	defer httpServer.Close()
	defer close(release)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: httpServer.URL + endpoint, HTTPClient: &http.Client{Transport: testTokenTransport("test-token")},
	}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	returned := make(chan error, 1)
	go func() {
		_, err := session.CallTool(call, &mcp.CallToolParams{Name: tool})
		returned <- err
	}()
	select {
	case <-started:
	case err := <-returned:
		t.Fatalf("operation did not start: %v", err)
	case <-ctx.Done():
		t.Fatal("operation did not start")
	}
	cancel()
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("client cancellation did not reach the operation")
	}
	if err := <-returned; !errors.Is(err, context.Canceled) {
		t.Fatalf("client returned %v", err)
	}
}
