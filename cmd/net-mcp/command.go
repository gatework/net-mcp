package main

import (
	"context"
	"errors"
	"flag"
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
		case "--help", "-h":
			if querycli.JSONRequested(args) {
				return querycli.TopicHelp(ctx, helpTree(), out, diag)
			}
		case "--version":
			if querycli.JSONRequested(args) {
				return querycli.Run(ctx, "net-mcp", args, out, diag)
			}
		case "serve":
			if i+1 < len(args) && (args[i+1] == "--help" || args[i+1] == "-h") && querycli.JSONRequested(args) {
				topic, _, _ := helpTree().Find([]string{"serve"})
				return querycli.TopicHelp(ctx, topic, out, diag)
			}
		case "suite":
			return suiteStatus(ctx, args, out, diag)
		case "query", "diagnose", "evidence", "config":
			return querycli.Run(ctx, "net-mcp", args, out, diag)
		case "change", "token", "audit":
			args = controlArgs(args, i)
		default:
			if args[i] != "serve" && !strings.HasPrefix(args[i], "-") && querycli.JSONRequested(args) {
				return querycli.Run(ctx, "net-mcp", args, out, diag)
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

func controlArgs(args []string, i int) []string {
	if i == 0 {
		return args
	}
	at := min(i+2, len(args))
	return slices.Concat(args[i:at], args[:i], args[at:])
}

// An administrator with access to a named service socket need not read
// that service's private Gatework installation or provision a personal one.
func standaloneCommand(args []string) bool {
	i := commandIndex(args)
	if i < len(args) && args[i] == "suite" {
		return true
	}
	if i+1 < len(args) {
		help := args[i+1] == "--help" || args[i+1] == "-h"
		switch args[i] {
		case "serve":
			return i == 0 && help
		case "change", "token", "audit":
			if help {
				return true
			}
			_, socket, err := parseControl(controlArgs(args, i), querycli.JSONRequested(args))
			return errors.Is(err, flag.ErrHelp) || err == nil && socket != ""
		}
	}
	return false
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
