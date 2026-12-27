// Command net-mcp serves the Gatework network operations over MCP.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gatework/net-mcp/internal/querycli"
)

func main() {
	if !standaloneCommand(os.Args[1:]) {
		if code := querycli.Start("net-mcp", os.Args[1:], os.Stdout, os.Stderr); code != 0 {
			os.Exit(code)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runCommand(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
