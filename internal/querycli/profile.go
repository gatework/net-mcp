package querycli

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/gatework/netops/cli"
	"github.com/gatework/netops/operator"
)

func (in *invocation) remote(ctx context.Context, endpoint, token string) (object, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "net-mcp", Version: cli.Version()}, nil)
	httpClient := &http.Client{
		Timeout:       time.Minute,
		Transport:     &oauth2.Transport{Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	transport := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, MaxRetries: -1, DisableStandaloneSSE: true}
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: strings.ReplaceAll(in.op.ID, ".", "_"), Arguments: in.args})
	if err != nil {
		return nil, err
	}
	return in.validateReply(reply)
}

func (in *invocation) validateReply(reply *mcp.CallToolResult) (object, error) {
	// Accept only structured replies from this specific query. Text messages
	// can include diagnostics unsuitable for logging or machine consumption.
	if reply == nil {
		return nil, operator.ErrResult
	}
	doc, ok := reply.StructuredContent.(object)
	if !ok || operator.InputValidator(in.op.OutputSchema)(doc) != nil {
		return nil, operator.ErrResult
	}
	schema, status := doc["schema"], doc["status"]
	if reply.IsError != (status == "error") || schema != in.op.ID+".v1" && !(reply.IsError && schema == in.op.ID+".error.v1") {
		return nil, operator.ErrResult
	}
	switch status {
	case "ok", "error", "partial", "findings", "unknown", "incomplete", "needs_review", "unconfirmed", "requires_operator":
		return doc, nil
	default:
		return nil, operator.ErrResult
	}
}
