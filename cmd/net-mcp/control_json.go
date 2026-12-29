package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

var (
	errControlArguments   = errors.New("invalid management arguments")
	errControlConfig      = errors.New("invalid management configuration")
	errControlApproval    = errors.New("approval was not confirmed")
	errControlUnconfirmed = errors.New("management write unconfirmed, inspect the audit before retrying")
	errControlExportLimit = errors.New("export exceeds the single document limit, use JSON Lines")
)

// A controlExitError signals that a safe issue code has already reached stdout.
type controlExitError struct {
	code  int
	issue string
}

func (e *controlExitError) Error() string { return e.issue }

func runControlJSON(ctx context.Context, out io.Writer, socket string, req controlRequest, group string, err error) error {
	id := "net-mcp." + req.Action
	if req.Action == "" {
		id = "net-mcp.control"
	}
	var result any
	switch {
	case errors.Is(err, flag.ErrHelp):
		err = nil
		path := []string{group}
		if req.Action != "" {
			path = strings.Split(req.Action, ".")
		}
		topic, _, findErr := helpTree().Find(path)
		if findErr != nil {
			err = errControlArguments
			break
		}
		help := ncli.HelpResult(topic)
		help["usage"] = controlUsage
		result = help
	case err == nil:
		result, err = controlJSONResult(ctx, socket, req)
	}
	doc := map[string]any{"schema": id + ".v1", "status": "ok", "result": result,
		"evidence": []any{}, "issues": []any{}, "next_actions": []any{}}
	if err != nil {
		failure := controlFailure(ctx, err)
		doc["schema"] = id + ".error.v1"
		doc["status"] = "error"
		doc["result"] = nil
		doc["issues"] = []map[string]string{{"code": failure.issue}}
		err = failure
	}
	if encodeErr := term.WriteJSON(out, doc); encodeErr != nil {
		return errors.New("management output failed, verify the operation before retrying")
	}
	return err
}

// Project allowlisted fields instead of serializing the socket reply. Secret,
// server error text and local token file paths never enter machine output.
func controlJSONResult(ctx context.Context, socket string, r controlRequest) (any, error) {
	switch r.Action {
	case "change.approve":
		if err := approveControl(ctx, socket, r, io.Discard); err != nil {
			return nil, err
		}
		return map[string]any{"id": r.ID, "approved": true}, nil
	case "change.issue-token":
		if err := receiveServiceToken(ctx, socket, r); err != nil {
			return nil, err
		}
		return map[string]any{"id": r.ID, "delivered": true}, nil
	case "token.issue", "token.rotate":
		var token security.Token
		if err := receiveTokenFile(ctx, socket, r, &token); err != nil {
			return nil, err
		}
		return map[string]any{"token": token, "delivered": true}, nil
	case "audit.export":
		return auditDocument(ctx, socket, r)
	}
	reply, err := controlRPC(ctx, socket, r)
	if err != nil {
		return nil, err
	}
	switch r.Action {
	case "token.list":
		if reply.Tokens == nil {
			reply.Tokens = []security.Token{}
		}
		return map[string]any{"tokens": reply.Tokens}, nil
	case "token.revoke":
		return map[string]any{"id": r.ID, "revoked": true}, nil
	case "audit.list":
		if reply.Events == nil {
			reply.Events = []security.Event{}
		}
		return map[string]any{"events": reply.Events}, nil
	case "audit.show":
		if len(reply.Events) != 1 || reply.Events[0].ID != r.Filter.ID {
			return nil, errors.New("unexpected audit event")
		}
		return reply.Events[0], nil
	default:
		return nil, errControlArguments
	}
}

func auditDocument(ctx context.Context, socket string, r controlRequest) (any, error) {
	// Keep the streaming JSON Lines mode for large exports. Do not write a
	// partial array on a failed page, which would leave no room for an error.
	const maxEventBytes = 64 << 20
	remaining := maxEventBytes
	events := []json.RawMessage{}
	err := visitAudit(ctx, socket, r, func(event security.Event) error {
		b, err := json.Marshal(event)
		if err != nil {
			return fmt.Errorf("encode audit event: %w", err)
		}
		remaining -= len(b) + 1
		if remaining < 0 {
			return errControlExportLimit
		}
		events = append(events, b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"events": events}, nil
}

func controlExchangeError(r controlRequest, err error) error {
	switch r.Action {
	case "token.issue", "token.rotate", "token.revoke", "change.approve", "change.issue-token":
		return errors.Join(errControlUnconfirmed, err)
	default:
		return err
	}
}

// Older daemons send only free text. Never infer a write outcome from
// prose. Require reconciliation if the old peer rejected a mutation.
func controlReplyError(r controlRequest, reply controlReply) error {
	switch reply.Code {
	case "permission_denied":
		return security.ErrDenied
	case "write_unconfirmed":
		return errControlUnconfirmed
	case "":
		return controlExchangeError(r, errors.New(reply.Error))
	default:
		if reply.Error != "" {
			return errors.New(reply.Error)
		}
		return errors.New("management operation failed")
	}
}

func controlFailure(ctx context.Context, err error) *controlExitError {
	switch {
	case errors.Is(err, errControlUnconfirmed):
		return &controlExitError{term.ExitUndecided, "write_unconfirmed"}
	case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		return &controlExitError{term.ExitInterrupted, "interrupted"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return &controlExitError{term.ExitError, "timeout"}
	case errors.Is(err, errControlArguments):
		return &controlExitError{term.ExitUsage, "invalid_arguments"}
	case errors.Is(err, errControlConfig):
		return &controlExitError{term.ExitUsage, "invalid_configuration"}
	case errors.Is(err, errControlApproval):
		return &controlExitError{term.ExitUndecided, "confirmation_required"}
	case errors.Is(err, security.ErrDenied), errors.Is(err, errChangeUnavailable), errors.Is(err, errControlDenied):
		return &controlExitError{term.ExitError, "permission_denied"}
	case errors.Is(err, errControlExportLimit):
		return &controlExitError{term.ExitError, "result_too_large"}
	default:
		return &controlExitError{term.ExitError, "operation_failed"}
	}
}
