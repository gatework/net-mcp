package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/gatework/netops/v2/term"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

type resolvedOperationKey struct{}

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
			// The compact dispatcher fills this with the validated descriptor
			// after routing. Do not infer the operation from raw arguments.
			tool := nativeName(op)
			var resolved string
			ctx = context.WithValue(ctx, resolvedOperationKey{}, &resolved)
			start := time.Now()
			requestID := rand.Text()
			ctx = term.WithRequestID(ctx, requestID)
			module, _, _ := strings.Cut(op, ".")
			logger.LogAttrs(ctx, slog.LevelDebug, "operation", slog.String("request_id", requestID),
				slog.String("tool", tool), slog.String("module", module), slog.String("operation", op), slog.String("stage", "started"))
			reply, err := next(ctx, method, req)
			if resolved != "" {
				op = resolved
				module, _, _ = strings.Cut(op, ".")
			}
			status, level := stdioOutcome(reply, err)
			logger.LogAttrs(context.WithoutCancel(ctx), level, "operation", slog.String("request_id", requestID),
				slog.String("tool", tool), slog.String("module", module), slog.String("operation", op), slog.String("stage", "finished"),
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
	case doc.Status == "needs_review" || doc.Status == "partial" || doc.Status == "requires_operator" || doc.Status == "findings":
		return doc.Status, slog.LevelWarn
	default:
		return doc.Status, slog.LevelInfo
	}
}
