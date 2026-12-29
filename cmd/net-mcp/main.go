// Command net-mcp serves the Gatework network operations over MCP.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gatework/net-mcp/internal/querycli"
	ncli "github.com/gatework/netops/v2/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if ncli.DiscoveryRequest(os.Args[1:]) {
		os.Exit(ncli.Discover(ctx, helpTree(), os.Args[1:], os.Stdout, os.Stderr))
	}
	if !standaloneCommand(os.Args[1:]) {
		var code int
		ctx, code = querycli.StartContext(ctx, "net-mcp", os.Args[1:], os.Stdout, os.Stderr)
		if code != 0 {
			stop()
			os.Exit(code)
		}
	}
	code := runCommand(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
