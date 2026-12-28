package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/gatework/net-mcp/internal/observe"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	baseline "github.com/gatework/baseline/operator"
	firemon "github.com/gatework/firemon/operator"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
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
	allow := flags.String("allow", "", "explicitly enable collect,plan,save,verify,sensitive_read,ip,mac,hostname,interface_description")
	manifest := flags.String("config", "", "private provider manifest")
	catalog := flags.String("catalog", "compact", "default, baseline-ai, full, compact, firemon-ai, netdisco, zabbix or assurance tool catalog")
	ndConfig := flags.String("netdisco-config", "", "absolute path to the private read-only Netdisco configuration")
	showVersion := flags.Bool("version", false, "show the executable version")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(out, "net-mcp suite status --json  查看默认 stdio 能力和构建模块\nnet-mcp query|diagnose|evidence|config --help  查询与历史证据，支持 --json\nnet-mcp --catalog netdisco|zabbix|assurance --config FILE\nnet-mcp serve [--config FILE] --policy FILE     启动具名授权的 HTTP 服务\nnet-mcp token|audit|change --help 查看本机管理命令\nnet-mcp --catalog netdisco --netdisco-config FILE\nnet-mcp [--catalog default|baseline-ai|full|compact|firemon-ai] [--allow collect,plan,save,verify,sensitive_read,ip,mac,hostname,interface_description] [--version]\nnet-mcp --catalog baseline-ai [--allow sensitive_read[,collect]]\n个人目录缺省按授权提供查询和人工交接。Baseline 默认 4 项，sensitive_read 开放 11 项读取，另授 collect 可补采单台。旧入口使用 --catalog full，托管服务使用 serve --baseline-catalog full。collect 授权同时允许启动监听任务。")
		return err
	} else if err != nil {
		return errors.New("net-mcp: 启动参数无效，请用 --help 查看启动方式")
	}
	provider := *catalog == "netdisco" || *catalog == "zabbix" || *catalog == "assurance"
	if flags.NArg() != 0 || (!provider && *catalog != "default" && *catalog != "baseline-ai" && *catalog != "compact" && *catalog != "full" && *catalog != "firemon-ai") ||
		provider && *allow != "" || *ndConfig != "" && (*catalog != "netdisco" || *manifest != "") || *manifest != "" && !provider {
		return errors.New("net-mcp: 请用 --help 查看启动方式")
	}
	if *showVersion {
		_, err := fmt.Fprintln(out, "net-mcp", version)
		return err
	}
	if err := checkStdioEnvironment(); err != nil {
		return err
	}
	logger, closeLog, err := bootstrap.ProcessLogger(os.Stderr, "net-mcp", os.Getenv("GATEWORK_LOG_LEVEL"))
	if err != nil {
		return errors.New("net-mcp: GATEWORK_LOG_LEVEL 仅允许 off、debug、info、warn 或 error")
	}
	defer closeLog()
	if *catalog == "firemon-ai" {
		return serveFiremonAI(ctx, version, *allow, logger)
	}
	if *ndConfig != "" {
		return personalNetdisco(ctx, version, *ndConfig, logger)
	}
	if provider {
		return serveProvider(ctx, *manifest, *catalog, version, logger)
	}
	ops, closeSession, err := stdioSession(*catalog, *allow)
	if err != nil {
		return err
	}
	defer closeSession()
	ops = server.PersonalCollections(ops, processLayout())
	build := server.New
	if *catalog == "compact" || *catalog == "default" {
		build = server.NewCompact
	}
	srv, err := build(version, ops, *allow)
	if err != nil {
		return errors.New("net-mcp: 无法初始化操作目录，请检查 --allow 授权和操作声明")
	}
	return servePersonal(ctx, srv, logger, ops)
}

func stdioSession(profile, allow string) ([]operator.Operation, func(), error) {
	grants, err := operator.ParseGrants(allow)
	if err != nil {
		return nil, nil, errors.New("net-mcp: --allow 授权无效")
	}
	if profile == "full" {
		ops, closeSession := suite.Session()
		return legacyBaselineCatalog(ops, grants, false), closeSession, nil
	}
	ops, closeSession := suite.AssistantSession(profile == "baseline-ai", grants)
	if profile != "baseline-ai" {
		// Keep native aggregate handlers bound to their original domain catalogs.
		ops = append(ops, legacyBaselineCatalog(baseline.Operations(), grants, true)...)
	}
	return ops, closeSession, nil
}

// Legacy personal descriptors contain effects but omit the permission of
// the corresponding bound operation. Reuse the native declarations without
// substituting their environment-specific routes or invocation handlers.
var legacyBaselineAccess = sync.OnceValue(func() map[string]operator.AccessGroup {
	access := make(map[string]operator.AccessGroup)
	for _, op := range baseline.OperationsForEnvironment("", "") {
		permission, scope := op.ManagedAccess()
		access[op.ID] = operator.AccessGroup{
			Effect: op.Effect, Permission: permission, Scope: scope,
			Names: strings.TrimPrefix(op.ID, "baseline."),
		}
	}
	return access
})

func legacyBaselineCatalog(ops []operator.Operation, grants operator.Grants, reviewOnly bool) []operator.Operation {
	visible := ops[:0]
	for _, op := range ops {
		if reviewOnly && !server.BaselineReview(op) {
			continue
		}
		if strings.HasPrefix(op.ID, "baseline.") {
			group := legacyBaselineAccess()[op.ID]
			if allowed, err := grants.Permits(group.Permission); err != nil || !allowed {
				continue
			}
			op = operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{group})[0]
		}
		visible = append(visible, op)
	}
	return visible
}

func serveProvider(ctx context.Context, manifest, name, version string, logger *slog.Logger) error {
	cfg, err := observe.Load(manifest)
	if err != nil {
		return err
	}
	runtime, err := observe.Personal(ctx, cfg)
	if err != nil {
		return err
	}
	defer runtime.Close()
	var ops []operator.Operation
	for _, op := range runtime.Operations(name) {
		if p, _ := op.ManagedAccess(); p == "read" || p == "online_read" {
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		return errors.New("net-mcp: provider is not configured")
	}
	srv, err := server.New(version, ops, "collect")
	if err != nil {
		return fmt.Errorf("net-mcp: provider catalog: %w", err)
	}
	return servePersonal(ctx, srv, logger, ops)
}

func serveFiremonAI(ctx context.Context, version, allow string, logger *slog.Logger) error {
	name := os.Getenv("GATEWORK_ENVIRONMENT")
	if allow != "" || name == "" {
		return errors.New("firemon-ai requires a fixed GATEWORK_ENVIRONMENT and does not accept --allow")
	}
	env := processLayout()
	env.App = "firemon"
	if _, err := env.ReadEnvironment(ctx, name, ""); err != nil {
		return err
	}
	artifacts, err := artifactPath(env, name)
	if err != nil {
		return err
	}
	ops := server.FiremonAI(firemon.OperationsForEnvironment(name, artifacts))
	srv, err := server.NewCompact(version, ops, "plan")
	if err != nil {
		return err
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

func checkStdioEnvironment() error { return observe.CheckPersonalEnvironment() }
