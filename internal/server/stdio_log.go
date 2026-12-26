package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/operator"
)

// LogStdio attaches optional local diagnostics. Resolve untrusted tool names
// against the validated catalog. Do not record client IDs, arguments, result
// bodies, transport errors or any user-supplied operation names.
func LogStdio(ctx context.Context, srv *mcp.Server, logger *slog.Logger, ops []operator.Operation) {
	if !logger.Enabled(ctx, slog.LevelError) {
		return
	}
	names := map[string]string{}
	for _, op := range ops {
		names[nativeName(op.ID)] = op.ID
	}
	for _, op := range navigationRoutes() {
		names[nativeName(op.ID)] = op.ID
	}
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if !ok || method != "tools/call" {
				return next(ctx, method, req)
			}
			op := names[call.Params.Name]
			if op == "" {
				op = "unknown"
			}
			start := time.Now()
			requestID := rand.Text()
			module, _, _ := strings.Cut(op, ".")
			logger.LogAttrs(ctx, slog.LevelDebug, "operation", slog.String("request_id", requestID),
				slog.String("module", module), slog.String("operation", op), slog.String("stage", "started"))
			reply, err := next(ctx, method, req)
			status, level := stdioOutcome(reply, err)
			logger.LogAttrs(context.WithoutCancel(ctx), level, "operation", slog.String("request_id", requestID),
				slog.String("module", module), slog.String("operation", op), slog.String("stage", "finished"),
				slog.String("status", status), slog.Int64("duration_ms", time.Since(start).Milliseconds()))
			return reply, err
		}
	})
}

func stdioOutcome(reply mcp.Result, err error) (string, slog.Level) {
	r, ok := reply.(*mcp.CallToolResult)
	if !ok || r == nil || err != nil {
		return "protocol_error", slog.LevelError
	}
	var doc struct{ Status string }
	body, ok := r.StructuredContent.(json.RawMessage)
	if !ok || json.Unmarshal(body, &doc) != nil {
		return "invalid_result", slog.LevelError
	}
	if doc.Status == "" && !r.IsError {
		// Compact catalog search returns matches without a domain envelope.
		return "ok", slog.LevelInfo
	}
	failed, known := resultStatus(doc.Status)
	switch {
	case !known:
		return "invalid_result", slog.LevelError
	case failed || r.IsError:
		return doc.Status, slog.LevelError
	case doc.Status == "unknown" || doc.Status == "partial" || doc.Status == "incomplete" || doc.Status == "unconfirmed":
		return doc.Status, slog.LevelWarn
	default:
		return doc.Status, slog.LevelInfo
	}
}
