package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/operator"
)

func run(ctx context.Context, args []string, out io.Writer) error {
	version := ncli.Version()
	if len(args) > 0 {
		switch args[0] {
		case "change", "token", "audit":
			return runControl(ctx, args, out)
		}
	}
	if len(args) > 0 && args[0] == "serve" {
		return serve(ctx, version, args[1:], out, os.Stderr)
	}
	flags := flag.NewFlagSet("net-mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	allow := flags.String("allow", "", "explicitly enable collect,plan,verify")
	catalog := flags.String("catalog", "full", "full, compact or netdisco tool catalog")
	ndConfig := flags.String("netdisco-config", "", "absolute path to the private read-only Netdisco configuration")
	showVersion := flags.Bool("version", false, "show the executable version")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(out, "net-mcp serve --policy FILE     启动具名授权的 HTTP 服务\nnet-mcp token|audit|change --help 查看本机管理命令\nnet-mcp --catalog netdisco --netdisco-config FILE\nnet-mcp [--catalog full|compact] [--allow collect,plan,verify] [--version]\n通过标准输入和输出为本地 MCP 客户端提供 Gatework 运维工具。缺省允许本地查询和人工执行交接。collect 授权同时允许启动监听任务。")
		return err
	} else if err != nil {
		return errors.New("net-mcp: 启动参数无效，请用 --help 查看启动方式")
	}
	if flags.NArg() != 0 || (*catalog != "compact" && *catalog != "full" && *catalog != "netdisco") || (*catalog == "netdisco") != (*ndConfig != "") || *ndConfig != "" && *allow != "" {
		return errors.New("net-mcp: 请用 --help 查看启动方式")
	}
	if *showVersion {
		_, err := fmt.Fprintln(out, "net-mcp", version)
		return err
	}
	if err := checkStdioEnvironment(); err != nil {
		return err
	}
	logger, err := bootstrap.OperationLogger(os.Stderr, os.Getenv("GATEWORK_LOG_LEVEL"))
	if err != nil {
		return errors.New("net-mcp: GATEWORK_LOG_LEVEL 仅允许 off、debug、info、warn 或 error")
	}
	if *ndConfig != "" {
		return personalNetdisco(ctx, version, *ndConfig, logger)
	}
	ops, closeSession := suite.Session()
	defer closeSession()
	build := server.New
	if *catalog == "compact" {
		build = server.NewCompact
	}
	srv, err := build(version, ops, *allow)
	if err != nil {
		return errors.New("net-mcp: 无法初始化操作目录，请检查 --allow 授权和操作声明")
	}
	return servePersonal(ctx, srv, logger, ops)
}

func servePersonal(ctx context.Context, srv *mcp.Server, logger *slog.Logger, ops []operator.Operation) error {
	limits := serviceLimits()
	srv.AddReceivingMiddleware(limits)
	server.LogStdio(ctx, srv, logger, ops)
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("net-mcp: stdio transport failed")
	}
	return nil
}

// The stdio client may select another environment on individual calls. A
// personal session must therefore have a data root separate from the daemon.
func checkStdioEnvironment() error {
	if os.Getenv("GATEWORK_DEPLOY_ENV_FILE") != "" {
		return errors.New("net-mcp: use a development account without deployment credentials for stdio")
	}
	home, _ := os.UserHomeDir()
	layout := bootstrap.Env{App: "net-mcp", Home: home, Environ: bootstrap.Environ(os.Environ())}
	if layout.DataRoot() == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(layout.DataRoot(), "environments"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("net-mcp: cannot check stdio data root")
	}
	for _, entry := range entries {
		dir := layout.ToolDir(entry.Name())
		if dir == "" || !entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
			continue
		}
		_, err := os.Lstat(filepath.Join(dir, "security.sqlite"))
		if !errors.Is(err, fs.ErrNotExist) {
			return errors.New("net-mcp: stdio requires a separate development GATEWORK_DATA_HOME")
		}
	}
	return nil
}
