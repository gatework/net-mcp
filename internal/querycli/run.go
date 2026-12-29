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
	_, code := StartContext(context.Background(), name, args, out, diag)
	return code
}

// StartContext returns the validated process snapshot to the query or service.
func StartContext(ctx context.Context, name string, args []string, out, diag io.Writer) (context.Context, int) {
	opts := cli.ProcessOptions(func() *cobra.Command { return new(invocation).command(name) }, args)
	if opts.Command == "help" || opts.Command == "version" {
		return ctx, term.ExitOK
	}
	ctx, err := opts.StartContext(ctx, "net-mcp")
	if err != nil {
		if JSONRequested(args) {
			doc := rejected("net-mcp.start", bootstrap.ErrConfig, "")
			if action := bootstrap.InitCommand(err); action != "" {
				doc["next_actions"] = []object{{"command": action, "effect": "local_write"}}
			}
			return ctx, emit(out, diag, true, doc)
		}
		_, _ = fmt.Fprintln(diag, err)
		return ctx, term.ExitUsage
	}
	return ctx, term.ExitOK
}

// TopicHelp preserves the query envelope for a linked help tree.
func TopicHelp(ctx context.Context, topic *cobra.Command, out, diag io.Writer) int {
	request := term.RequestID(term.WithRequest(ctx))
	return emit(out, diag, true, term.OperationDocument("", request, success("cli.help", cli.HelpResult(topic))))
}

// Commands exposes only static query definitions.
func Commands(name string) *cobra.Command { return new(invocation).command(name) }

// Main runs a standalone query process and releases signal handlers before exit.
func Main(name string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cli.DiscoveryRequest(os.Args[1:]) {
		return cli.Discover(ctx, Commands(name), os.Args[1:], os.Stdout, os.Stderr)
	}
	ctx, code := StartContext(ctx, name, os.Args[1:], os.Stdout, os.Stderr)
	if code != 0 {
		return code
	}
	return Run(ctx, name, os.Args[1:], os.Stdout, os.Stderr)
}

// Keep typed help intact until the caller has selected an output contract.
// Cobra still writes human help and version text to the embedded buffer.
type queryOutput struct {
	bytes.Buffer
	document *term.Document
}

func (help *queryOutput) WriteDocument(d term.Document) error {
	help.document = &d
	return nil
}

func queryArgumentError(err error) error {
	if errors.Is(err, operator.ErrArguments) {
		return err
	}
	if issue, ok := term.IssueOf(err); ok {
		return term.WithIssue(operator.ErrArguments, issue)
	}
	if issue, ok := cli.FlagIssue(err); ok {
		return term.WithIssue(operator.ErrArguments, issue)
	}
	return operator.ErrArguments
}

// Run writes one document, including on usage errors when JSON was requested.
func Run(ctx context.Context, name string, args []string, out, diag io.Writer) int {
	ctx = term.WithRequest(ctx)
	request := term.RequestID(ctx)
	in := new(invocation)
	var help queryOutput
	root := in.command(name)
	root.SetArgs(append([]string{}, args...))
	root.SetOut(&help)
	root.SetErr(diag)
	cmd, err := cli.Execute(ctx, root)
	if cmd == nil {
		cmd = root
	}
	machine := cli.MachineOutput(cmd, args)
	if err != nil {
		id, _ := operationID(cmd)
		return emit(out, diag, machine, rejected(id, queryArgumentError(err), request))
	}
	if help.document != nil || help.Len() > 0 {
		return help.render(root, request, machine, out, diag)
	}
	if in.op.ID == "" {
		return emit(out, diag, machine, rejected("", operator.ErrArguments, request))
	}
	// Diagnostics must not create log files for configuration inspection.
	cmdName, _, _ := strings.Cut(in.op.ID, ".")
	opts := bootstrap.ProcessOptions{Command: cmdName}
	logger, closeLog, err := opts.LoggerContext(ctx, diag, "net-mcp", os.Getenv("GATEWORK_LOG_LEVEL"))
	if err != nil {
		return emit(out, diag, machine, rejected(in.op.ID, bootstrap.ErrConfig, request))
	}
	defer closeLog()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	started := time.Now()
	doc, err := in.call(ctx)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		doc = rejected(in.op.ID, err, request)
	} else if doc["schema"] != term.OperationSchema {
		doc = term.OperationDocument(in.op.ID, request, doc)
	}
	status, _ := doc["status"].(string)
	code := emit(out, diag, machine, doc)
	request, _ = doc["request_id"].(string)
	level := slog.LevelInfo
	if queryFailed(doc) || code == term.ExitError && status != "partial" {
		level = slog.LevelError
	} else if status != "ok" {
		level = slog.LevelWarn
	}
	logger.LogAttrs(context.WithoutCancel(ctx), level, "operation", slog.String("operation", in.op.ID),
		slog.String("module", "net-mcp"), slog.Int("exit_code", code),
		slog.String("request_id", request), slog.String("stage", "finished"),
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

func success(id string, v any) object {
	return object{"schema": id + ".v1", "status": "ok", "result": v, "issues": []any{}, "evidence": []any{}, "next_actions": []any{}}
}

func rejected(id string, err error, request string) object {
	if id == "" {
		id = "cli.query"
	}
	status := "failed"
	issue := operator.ErrorIssue(err)
	switch {
	case errors.Is(err, context.Canceled):
		issue.Code, status = "interrupted", "interrupted"
	case errors.Is(err, context.DeadlineExceeded):
		issue.Code = "timeout"
	case errors.Is(err, bootstrap.ErrConfig):
		issue.Code, status = "invalid_configuration", "invalid"
	case errors.Is(err, operator.ErrArguments):
		status = "invalid"
	case errors.Is(err, operator.ErrDenied):
		status = "denied"
	case errors.Is(err, term.ErrResultEncoding):
		issue.Code = "invalid_result"
	case errors.Is(err, term.ErrResultLimit), failure.Primary(err) == failure.CodeLimit:
		issue.Code = string(failure.CodeLimit)
	}
	return term.OperationDocument(id, request, object{"schema": id + ".v1", "status": status, "result": nil, "issues": []term.Issue{issue}, "evidence": []any{}, "next_actions": []any{}})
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
	if machine {
		status, _ := doc["status"].(string)
		if err := term.WriteOutcome(out, doc); err != nil {
			// Only pre-delivery failures permit a replacement document.
			if errors.Is(err, term.ErrResultEncoding) || errors.Is(err, term.ErrResultLimit) {
				id, _ := doc["operation"].(string)
				request, _ := doc["request_id"].(string)
				_ = term.WriteOutcome(out, rejected(id, err, request))
			}
			return term.ExitError
		}
		return term.ExitStatus(status)
	}
	id, _ := doc["operation"].(string)
	status, _ := doc["status"].(string)
	issue := issueCode(doc)
	code := term.ExitStatus(status)
	if queryFailed(doc) {
		if issue == "" {
			issue = "operation_failed"
		}
		_, _ = fmt.Fprintln(diag, issue)
		if code == term.ExitUsage {
			_, _ = fmt.Fprintln(diag, "请用 --help 检查参数和配置。")
		}
		return code
	}
	if _, err := fmt.Fprintln(out, id, status, issue); err != nil {
		return term.ExitError
	}
	if err := term.WriteJSON(out, doc["result"]); err != nil {
		return term.ExitError
	}
	return code
}

func (help *queryOutput) render(root *cobra.Command, request string, machine bool, out, diag io.Writer) int {
	if help.document != nil {
		return emit(out, diag, true, term.OperationDocument("", request, success("cli.help", help.document.Result)))
	}

	if machine {
		if version, _ := root.Flags().GetBool("version"); version {
			return emit(out, diag, true, term.OperationDocument("", request, success("cli.version", object{"name": root.Name(), "version": root.Version})))
		}
		return emit(out, diag, true, term.OperationDocument("", request, success("cli.help", object{"usage": help.String()})))
	}
	if _, err := help.WriteTo(out); err != nil {
		return term.ExitError
	}
	return term.ExitOK
}
