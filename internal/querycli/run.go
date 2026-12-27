// Package querycli adapts scoped observation operations to the standalone
// query binaries and the net-mcp query, diagnose, evidence and config commands.
package querycli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/net-mcp/internal/observe"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// Start binds one suite environment before dispatch. Preserve JSON mode for
// local commands and keep stdin/stdout clean on a failed MCP startup.
func Start(name string, args []string, out, diag io.Writer) int {
	opts := cli.ProcessOptions(func() *cobra.Command { return new(invocation).command(name) }, args)
	if opts.Command == "help" || opts.Command == "version" {
		return term.ExitOK
	}
	if err := opts.Start("net-mcp"); err != nil {
		if JSONRequested(args) {
			return emit(out, diag, true, rejected("net-mcp.start", bootstrap.ErrConfig))
		}
		_, _ = fmt.Fprintln(diag, err)
		return term.ExitUsage
	}
	return term.ExitOK
}

// Main runs a standalone query process and releases signal handlers before exit.
func Main(name string) int {
	if code := Start(name, os.Args[1:], os.Stdout, os.Stderr); code != 0 {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Run(ctx, name, os.Args[1:], os.Stdout, os.Stderr)
}

// Run writes one document, including on usage errors when JSON was requested.
func Run(ctx context.Context, name string, args []string, out, diag io.Writer) int {
	in := new(invocation)
	var help bytes.Buffer
	root := in.command(name)
	root.SetArgs(append([]string{}, args...))
	root.SetOut(&help)
	root.SetErr(diag)
	cmd, err := cli.Execute(ctx, root)
	machine := JSONRequested(args)
	if err != nil {
		if !errors.Is(err, operator.ErrArguments) {
			err = operator.ErrArguments
		}
		return emit(out, diag, machine, rejected(in.op.ID, err))
	}
	if help.Len() > 0 {
		if machine {
			if version, _ := root.Flags().GetBool("version"); version {
				return emit(out, diag, true, success("cli.version", object{"name": name, "version": root.Version}))
			}
			return emit(out, diag, true, success("cli.help", object{"usage": help.String()}))
		}
		if _, err := help.WriteTo(out); err != nil {
			return term.ExitError
		}
		return term.ExitOK
	}
	if in.op.ID == "" {
		return emit(out, diag, machine, rejected("", operator.ErrArguments))
	}
	machine, _ = cmd.Flags().GetBool("json")
	// Diagnostics must not create log files for configuration inspection.
	cmdName, _, _ := strings.Cut(in.op.ID, ".")
	opts := bootstrap.ProcessOptions{Command: cmdName}
	logger, closeLog, err := opts.Logger(diag, "net-mcp", os.Getenv("GATEWORK_LOG_LEVEL"))
	if err != nil {
		return emit(out, diag, machine, rejected(in.op.ID, bootstrap.ErrConfig))
	}
	defer closeLog()
	ctx, cancel := context.WithTimeout(term.WithRequest(ctx), time.Minute)
	defer cancel()
	started := time.Now()
	doc, err := in.call(ctx)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		doc = rejected(in.op.ID, err)
	} else if doc["schema"] == term.OperationSchema {
		doc = queryDocument(in.op.ID, doc)
	}
	status, _ := doc["status"].(string)
	code := emit(out, diag, machine, doc)
	level := slog.LevelInfo
	if status == "error" || code == term.ExitError {
		level = slog.LevelError
	} else if status != "ok" {
		level = slog.LevelWarn
	}
	logger.LogAttrs(context.WithoutCancel(ctx), level, "operation", slog.String("operation", in.op.ID),
		slog.String("module", "net-mcp"), slog.Int("exit_code", code),
		slog.String("request_id", term.RequestID(ctx)), slog.String("stage", "finished"),
		slog.String("status", status), slog.Int64("duration_ms", time.Since(started).Milliseconds()))
	return code
}

// JSONRequested detects machine output before command or flag validation.
func JSONRequested(args []string) bool {
	for i, arg := range args {
		key, value, inline := strings.Cut(arg, "=")
		switch key {
		case "--json", "-json":
			return true
		case "--format", "-format":
			if !inline && i+1 < len(args) {
				value = args[i+1]
			}
			if value == "json" {
				return true
			}
		}
	}
	return false
}

func (in *invocation) call(ctx context.Context) (object, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, err := observe.Load(in.config)
	if err != nil {
		return nil, bootstrap.ErrConfig
	}
	switch in.op.ID {
	case "config.show", "config.validate":
		if in.op.ID == "config.validate" && cfg.Validate(ctx) != nil {
			return nil, bootstrap.ErrConfig
		}
		return success(in.op.ID, cfg.Summary()), nil
	}
	module, _, _ := strings.Cut(in.op.ID, ".")
	if in.profile != "" {
		endpoint := cfg.Profiles[in.profile]
		token := os.Getenv("NET_MCP_BEARER_TOKEN")
		if endpoint == "" || strings.TrimSpace(token) == "" {
			return nil, bootstrap.ErrConfig
		}
		return in.remote(ctx, endpoint+"/mcp/"+module, token)
	}
	rt, err := observe.Personal(ctx, cfg)
	if err != nil {
		return nil, bootstrap.ErrConfig
	}
	defer rt.Close()
	registry, err := operator.NewRegistry(rt.Operations(module))
	if err != nil {
		return nil, operator.ErrResult
	}
	return registry.Call(ctx, in.op.ID, in.args, operator.Grants{"collect": true})
}

func queryFailed(doc object) bool {
	switch doc["status"] {
	case "denied", "invalid", "failed", "interrupted":
		return true
	}
	return false
}

// Keep the six-field CLI contract independent of the MCP transport envelope.
// Only project fields covered by the query schema.
func queryDocument(id string, doc object) object {
	schema, status := id+".v1", doc["status"]
	if queryFailed(doc) {
		schema, status = id+".error.v1", "error"
	}
	return object{
		"schema": schema, "status": status, "result": doc["result"],
		"issues": doc["issues"], "evidence": doc["evidence"], "next_actions": doc["next_actions"],
	}
}

func success(id string, v any) object {
	return object{"schema": id + ".v1", "status": "ok", "result": v, "issues": []any{}, "evidence": []any{}, "next_actions": []any{}}
}

func rejected(id string, err error) object {
	if id == "" {
		id = "cli.query"
	}
	issue := operator.ErrorIssue(err)
	switch {
	case errors.Is(err, context.Canceled):
		issue.Code = "interrupted"
	case errors.Is(err, context.DeadlineExceeded):
		issue.Code = "timeout"
	case errors.Is(err, bootstrap.ErrConfig):
		issue.Code = "invalid_configuration"
	case failure.Primary(err) == failure.CodeLimit:
		issue.Code = string(failure.CodeLimit)
	}
	return object{"schema": id + ".error.v1", "status": "error", "result": nil, "issues": []term.Issue{issue}, "evidence": []any{}, "next_actions": []any{}}
}

func exitCode(status, code string) int {
	switch status {
	case "ok":
		return term.ExitOK
	case "findings":
		return term.ExitFindings
	case "unknown", "partial", "incomplete", "needs_review", "unconfirmed", "requires_operator":
		return term.ExitUndecided
	case "error":
		switch code {
		case "invalid_arguments", "invalid_configuration":
			return term.ExitUsage
		case "interrupted":
			return term.ExitInterrupted
		}
	}
	return term.ExitError
}

func issueCode(doc object) string {
	switch issues := doc["issues"].(type) {
	case []term.Issue:
		if len(issues) > 0 {
			return issues[0].Code
		}
	case []object:
		if len(issues) > 0 {
			return term.SingleLine(fmt.Sprint(issues[0]["code"]))
		}
	case []any:
		if len(issues) > 0 {
			first, _ := issues[0].(object)
			if code, _ := first["code"].(string); code != "" {
				return term.SingleLine(code)
			}
		}
	}
	return ""
}

func emit(out, diag io.Writer, machine bool, doc object) int {
	status, _ := doc["status"].(string)
	issue := issueCode(doc)
	code := exitCode(status, issue)
	if machine {
		if err := term.WriteJSON(out, doc); err != nil {
			return term.ExitError
		}
		return code
	}
	if status == "error" {
		if issue == "" {
			issue = "operation_failed"
		}
		_, _ = fmt.Fprintln(diag, issue)
		if code == term.ExitUsage {
			_, _ = fmt.Fprintln(diag, "请用 --help 检查参数和配置。")
		}
		return code
	}
	if _, err := fmt.Fprintln(out, doc["schema"], status, issue); err != nil {
		return term.ExitError
	}
	if err := term.WriteJSON(out, doc["result"]); err != nil {
		return term.ExitError
	}
	return code
}
