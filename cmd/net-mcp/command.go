package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/querycli"
	"github.com/gatework/netops/v2/term"
)

func runCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	// Cobra accepts output flags before the command. Preserve its raw argv,
	// but move those flags behind a management subcommand for flag.FlagSet.
	i := commandIndex(args)
	if i < len(args) {
		switch args[i] {
		case "--version", "--help", "-h":
			if querycli.JSONRequested(args) {
				return querycli.Run(ctx, "net-mcp", args, out, diag)
			}
		case "query", "diagnose", "evidence", "config":
			return querycli.Run(ctx, "net-mcp", args, out, diag)
		case "change", "token", "audit":
			if i > 0 {
				at := min(i+2, len(args))
				args = slices.Concat(args[i:at], args[:i], args[at:])
			}
		}
	}
	err := run(ctx, args, out)
	if failure, ok := errors.AsType[*controlExitError](err); ok {
		return failure.code
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(diag, err)
		return term.ExitError
	}
	return term.ExitOK
}

// Only skip known persistent flags and their values. In particular, a
// --config value may itself be "query", and --catalog belongs to stdio.
func commandIndex(args []string) int {
	i := 0
	for i < len(args) {
		key, _, inline := strings.Cut(args[i], "=")
		switch key {
		case "--json", "-json":
			i++
		case "--format", "-format", "--config", "--profile":
			i++
			if !inline && i < len(args) {
				i++
			}
		default:
			return i
		}
	}
	return i
}
