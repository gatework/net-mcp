package querycli

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// profileTransport belongs to a single query. The MCP SDK converts rejected
// HTTP requests to protocol errors without preserving a typed HTTP status.
// Keep only the status, never a potentially sensitive upstream error body.
type profileTransport struct {
	base   http.RoundTripper
	status atomic.Int64
}

func (t *profileTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err == nil && req.Method == http.MethodPost {
		t.status.Store(int64(resp.StatusCode))
	}
	return resp, err
}

func (t *profileTransport) failure(err error) error {
	switch t.status.Load() {
	case http.StatusTooManyRequests:
		return term.WithIssue(err, term.Issue{Code: "rate_limited"})
	case http.StatusUnauthorized, http.StatusForbidden:
		return operator.ErrDenied
	default:
		return err
	}
}

func (in *invocation) remote(ctx context.Context, endpoint, token string) (object, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "net-mcp", Version: cli.Version()}, nil)
	roundTripper := &profileTransport{base: &oauth2.Transport{Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})}}
	httpClient := &http.Client{
		Timeout:       time.Minute,
		Transport:     roundTripper,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	transport := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, MaxRetries: -1, DisableStandaloneSSE: true}
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, roundTripper.failure(err)
	}
	defer func() { _ = session.Close() }()
	reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: strings.ReplaceAll(in.op.ID, ".", "_"), Arguments: in.args})
	if err != nil {
		return nil, roundTripper.failure(err)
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
	if !ok {
		return nil, operator.ErrResult
	}
	// Require the server's request ID and exact operation. A legacy
	// per-query payload cannot attest either field.
	if doc["schema"] != term.OperationSchema {
		return nil, operator.ErrResult
	}
	contract := in.op.WithResultVersions(1)
	if operator.InputValidator(contract.OutputSchema)(doc) != nil || reply.IsError != queryFailed(doc) {
		return nil, operator.ErrResult
	}
	return doc, nil
}
