// Command net-mcp serves the registered Gatework operations over local MCP stdio.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	ncli "github.com/gatework/netops/cli"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	version := ncli.Version()
	flags := flag.NewFlagSet("net-mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	allow := flags.String("allow", "", "explicitly enable collect,plan,verify")
	showVersion := flags.Bool("version", false, "show the executable version")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(out, "net-mcp [--allow collect,plan,verify] [--version]\n通过标准输入和输出为本地 MCP 客户端提供 Gatework 运维工具。缺省允许本地查询和人工执行交接。collect 授权同时允许启动监听任务。")
		return err
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("net-mcp: 请用 --help 查看启动方式")
	}
	if *showVersion {
		_, err := fmt.Fprintln(out, "net-mcp", version)
		return err
	}
	ops, closeSession := suite.Session()
	defer closeSession()
	srv, err := server.New(version, ops, *allow)
	if err != nil {
		return err
	}
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil {
		return fmt.Errorf("net-mcp: %w", err)
	}
	return nil
}
