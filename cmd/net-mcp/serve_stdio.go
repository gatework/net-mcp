package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/cli"
)

func run(ctx context.Context, args []string, out io.Writer) error {
	version := ncli.Version()
	if len(args) > 0 && args[0] == "serve" {
		return serve(ctx, version, args[1:], out, os.Stderr)
	}
	flags := flag.NewFlagSet("net-mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	allow := flags.String("allow", "", "explicitly enable collect,plan,verify")
	showVersion := flags.Bool("version", false, "show the executable version")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(out, "net-mcp serve                 启动 Streamable HTTP 服务\nnet-mcp [--allow collect,plan,verify] [--version]\n通过标准输入和输出为本地 MCP 客户端提供 Gatework 运维工具。缺省允许本地查询和人工执行交接。collect 授权同时允许启动监听任务。")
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
