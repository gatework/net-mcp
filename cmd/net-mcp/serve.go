package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	"github.com/gatework/net-mcp/internal/observe"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

const (
	defaultListen    = "127.0.0.1:8080"
	firemonEndpoint  = "/mcp/firemon"
	fabricEndpoint   = "/mcp/fabric"
	wirelessEndpoint = "/mcp/wireless"
	swteleEndpoint   = "/mcp/swtele"
	baselineEndpoint = "/mcp/baseline"
	netopsEndpoint   = "/mcp/netops"
	bamEndpoint      = "/mcp/bam"
)

type httpModule struct {
	path       string
	operations func(string, string) []operator.Operation
}

var httpModules = []httpModule{
	{firemonEndpoint, firemon.OperationsForEnvironment},
	{fabricEndpoint, fabric.OperationsForEnvironment},
	{wirelessEndpoint, wireless.OperationsForEnvironment},
	{swteleEndpoint, swtele.OperationsForEnvironment},
	{baselineEndpoint, baseline.OperationsForEnvironment},
	{netopsEndpoint, suite.ForEnvironment},
	{bamEndpoint, bamOperations},
}

type serveOptions struct {
	baselineCatalog                                       string
	config                                                observe.Config
	runtime                                               *observe.Runtime
	listen, allow, policy, socket, origin, netdiscoConfig string
	retention, approvalTTL                                time.Duration
}

func serve(ctx context.Context, version string, args []string, out, log io.Writer) error {
	var opts serveOptions
	flags, manifest := serveFlags(&opts)
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return printTopic(out, "serve")
	} else if err != nil {
		return err
	}
	if opts.baselineCatalog != "baseline-ai" && opts.baselineCatalog != "full" {
		return errors.New("net-mcp: --baseline-catalog 仅支持 baseline-ai 或 full")
	}
	manifestPath, err := serveManifest(*manifest)
	if err != nil {
		return err
	}
	if manifestPath != "" {
		c, err := observe.Load(manifestPath)
		if err != nil {
			return err
		}
		opts.netdiscoConfig = cmp.Or(opts.netdiscoConfig, c.Netdisco)
		opts.config.Zabbix = cmp.Or(opts.config.Zabbix, c.Zabbix)
		opts.config.Bindings = cmp.Or(opts.config.Bindings, c.Bindings)
		opts.policy = cmp.Or(opts.policy, c.Policy)
	}
	opts.config.Netdisco = opts.netdiscoConfig
	opts.config.Policy = opts.policy
	if err := opts.config.CheckPaths(); err != nil {
		return err
	}
	if flags.NArg() != 0 || opts.listen == "" || opts.policy == "" || opts.retention <= 0 || opts.approvalTTL <= 0 {
		return errors.New("net-mcp: 请用 serve --help 查看启动方式")
	}
	if err := checkDeploymentFile(processLayout(), os.Getenv("GATEWORK_DEPLOY_ENV_FILE")); err != nil {
		return err
	}
	logger, closeLog, err := bootstrap.ProcessOptions{}.LoggerContext(ctx, log, "net-mcp", cmp.Or(os.Getenv("GATEWORK_LOG_LEVEL"), "info"))
	if err != nil {
		return errors.New("net-mcp: invalid GATEWORK_LOG_LEVEL")
	}
	defer closeLog()
	return opts.run(ctx, version, logger)
}

func (o serveOptions) run(ctx context.Context, version string, logger *slog.Logger) error {
	// Service accounts can supply the suite data root without a home directory.
	layout := processLayout()
	if layout.DataRoot() == "" {
		return errors.New("net-mcp: set HOME or GATEWORK_HOME for the service account")
	}
	profile, err := layout.ReadEnvironment(ctx, "", "")
	if err != nil {
		return err
	}
	name := layout.EnvironmentName(profile)
	artifacts, err := artifactPath(layout, name)
	if err != nil {
		return err
	}
	dir := layout.ToolDir(name)
	if layout.Managed() {
		dir = layout.Paths(name).Security()
		if layout.CheckPath(dir) != nil {
			return errors.New("net-mcp: invalid managed service directories")
		}
		o.socket = cmp.Or(o.socket, os.Getenv("NET_MCP_CONTROL_SOCKET"))
	}
	o.socket, err = controlPath(layout, name, o.socket)
	if err != nil {
		return err
	}
	// An absent default profile enables standalone file operations. Explicitly
	// selecting "default" would instead require an inventory configuration.
	var environment string
	if profile != nil {
		environment = name
	}
	ceiling, err := o.permissionCeiling(name)
	if err != nil {
		return err
	}
	if o.config.Zabbix != "" || o.config.Bindings != "" {
		if profile == nil {
			return errors.New("net-mcp: observation catalogs require a managed inventory")
		}
		o.runtime, err = observe.Managed(ctx, o.config, name, profile.Inventory, ceiling["discover"])
		if err != nil {
			return err
		}
		defer o.runtime.Close()
	}
	if err := o.prepareServiceDirs(layout, name, artifacts); err != nil {
		return err
	}
	store, err := security.Open(ctx, filepath.Join(dir, "security.sqlite"), name)
	if err != nil {
		return err
	}
	defer store.Close()
	lease, err := store.ServeLease(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err = store.Prune(ctx, o.retention); err != nil {
		return err
	}

	modules, err := o.catalogs(version, environment, artifacts, profile, ceiling, store, logger)
	if err != nil {
		return err
	}
	defer closeCollections(modules)
	return o.listenAndServe(ctx, modules, store, name, logger)
}

func closeCollections(modules map[string]*server.Managed) {
	for _, m := range modules {
		m.CloseCollections()
	}
}

func (o serveOptions) permissionCeiling(name string) (map[string]bool, error) {
	policy, err := security.LoadPolicy(o.policy)
	if err != nil {
		return nil, err
	}
	if policy.Environment() != name {
		return nil, errors.New("net-mcp: policy environment mismatch")
	}
	return parseCeiling(o.allow)
}

func (o serveOptions) prepareServiceDirs(layout bootstrap.Env, name, artifacts string) error {
	if err := os.MkdirAll(artifacts, 0700); err != nil {
		return fmt.Errorf("net-mcp: artifacts: %w", err)
	}
	if layout.Managed() {
		if err := os.MkdirAll(layout.Paths(name).Run(), 0700); err != nil {
			return fmt.Errorf("net-mcp: control directory: %w", err)
		}
		if err := checkControlDirectory(o.socket); err != nil {
			return err
		}
	}
	return nil
}

func (m httpModule) catalog(environment, artifacts, profile string, bulk bool) []operator.Operation {
	if m.path != baselineEndpoint || profile == "full" {
		return m.operations(environment, artifacts)
	}
	items := baseline.AtomicOperationsForEnvironment(environment, artifacts)
	// Only the unified directory exposes the review routes. NewManaged
	// extracts the optional private pair for the controlled fleet queue.
	for _, op := range m.operations(environment, artifacts) {
		if server.BaselineReview(op) || bulk && (op.ID == "baseline.collect" || op.ID == "baseline.collect.preview") {
			items = append(items, op)
		}
	}
	return items
}

func (m httpModule) bindPathReplay(items []operator.Operation, runtime *observe.Runtime) {
	if m.path != netopsEndpoint || runtime == nil {
		return
	}
	replay := func(ctx context.Context, port suite.PathPort) (string, string) {
		return runtime.PathPort(ctx, observe.PathBinding(port))
	}
	for i, op := range items {
		if op.ID == "netops.path" {
			items[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				return op.Invoke(suite.WithPathMonitor(ctx, replay), args)
			}
			return
		}
	}
}

func (o serveOptions) catalogs(version, environment, artifacts string, profile *bootstrap.Environment, ceiling map[string]bool, store *security.Store, logger *slog.Logger) (map[string]*server.Managed, error) {
	var inventory string
	if profile != nil {
		inventory = profile.Inventory
	}
	modules := map[string]*server.Managed{}
	limits, bounds := serviceLimits()
	var changes bool
	for _, mod := range httpModules {
		m := strings.TrimPrefix(mod.path, "/mcp/")
		items := mod.catalog(environment, artifacts, o.baselineCatalog, ceiling["collect_bulk"])
		mod.bindPathReplay(items, o.runtime)
		endpoint, err := server.NewManaged(m, version, inventory, o.policy, items, ceiling, store, logger, limits, cancelWithHTTPRequest, bounds)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m, err)
		}
		if err := endpoint.BindCollectionStore(processLayout().DatabaseTarget(environment)); err != nil {
			return nil, fmt.Errorf("%s: %w", m, err)
		}
		modules[mod.path] = endpoint
		changes = changes || endpoint.SupportsChanges()
	}
	if (ceiling["deploy"] || ceiling["rollback"]) && !changes {
		return nil, errors.New("net-mcp: this build has no reviewed device executors; use the integrated suite build for managed changes")
	}
	if o.netdiscoConfig != "" {
		endpoint, err := o.netdiscoCatalog(version, inventory, ceiling, store, logger, limits, bounds)
		if err != nil {
			return nil, err
		}
		modules[netdiscoEndpoint] = endpoint
	} else {
		for permission, enabled := range ceiling {
			if enabled && (permission == "discover" || security.NetdiscoPermission(permission)) {
				return nil, fmt.Errorf("net-mcp: %s requires --netdisco-config", permission)
			}
		}
	}
	if o.runtime != nil {
		for _, name := range []string{"zabbix", "assurance"} {
			ops := o.runtime.Operations(name)
			if len(ops) == 0 {
				continue
			}
			endpoint, err := server.NewManaged(name, version, inventory, o.policy, ops, ceiling, store, logger, limits, cancelWithHTTPRequest, bounds)
			if err != nil {
				return nil, fmt.Errorf("net-mcp: %s catalog: %w", name, err)
			}
			modules["/mcp/"+name] = endpoint
		}
	}
	server.BindCatalogs(modules, environment, suite.Operations())
	return modules, nil
}

func (o serveOptions) listenAndServe(ctx context.Context, modules map[string]*server.Managed, store *security.Store, name string, logger *slog.Logger) error {
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", o.listen)
	if err != nil {
		return fmt.Errorf("net-mcp: listen: %w", err)
	}
	defer listener.Close()
	handler, err := managedHTTP(modules, store, o.policy, name, listener.Addr(), o.origin, logger)
	if err != nil {
		return err
	}
	var issue server.TokenIssuer
	if nd := modules[netdiscoEndpoint]; nd != nil {
		issue = nd.IssueNetdiscoToken
	}
	stop, err := startControl(ctx, o.socket, store, o.policy, o.approvalTTL, issue)
	if err != nil {
		return err
	}
	defer stop()
	urls := []string{"http://" + listener.Addr().String() + "/mcp"}
	for _, mod := range httpModules {
		urls = append(urls, "http://"+listener.Addr().String()+mod.path)
	}
	for _, path := range []string{netdiscoEndpoint, "/mcp/zabbix", "/mcp/assurance"} {
		if modules[path] != nil {
			urls = append(urls, "http://"+listener.Addr().String()+path)
		}
	}
	logger.InfoContext(ctx, "listening", slog.String("module", "net-mcp"), slog.Any("endpoints", urls))
	stopRetention := prunePeriodically(ctx, store, o.retention, logger)
	defer stopRetention()
	return serveHTTP(ctx, listener, handler)
}

func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		MaxHeaderBytes: 32 << 10, WriteTimeout: 6 * time.Minute, IdleTimeout: 2 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// net/http gives newly accepted connections five seconds to issue
		// their first request before classifying them as idle during shutdown.
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return errors.Join(err, srv.Close())
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return ctx.Err()
	}
}

func prunePeriodically(parent context.Context, store *security.Store, retention time.Duration, logger *slog.Logger) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := store.Prune(ctx, retention); err != nil && ctx.Err() == nil {
					logger.ErrorContext(ctx, "audit retention failed", slog.String("module", "net-mcp"))
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

func serveFlags(opts *serveOptions) (*flag.FlagSet, *string) {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	manifest := flags.String("config", os.Getenv("NET_MCP_CONFIG"), "private provider manifest")
	flags.StringVar(&opts.config.Zabbix, "zabbix-config", "", "path to private Zabbix configuration")
	flags.StringVar(&opts.config.Bindings, "bindings", "", "path to private port bindings")
	flags.StringVar(&opts.netdiscoConfig, "netdisco-config", "", "absolute path to the private Netdisco configuration")
	flags.StringVar(&opts.baselineCatalog, "baseline-catalog", "baseline-ai", "baseline-ai or full")
	flags.StringVar(&opts.listen, "listen", defaultListen, "HTTP listener address")
	flags.StringVar(&opts.allow, "allow", "", "deployment permission ceiling")
	flags.StringVar(&opts.policy, "policy", "", "required access policy file")
	flags.StringVar(&opts.socket, "socket", "", "management socket")
	flags.StringVar(&opts.origin, "origin", "", "external HTTPS origin")
	flags.DurationVar(&opts.retention, "audit-retention", 180*24*time.Hour, "audit retention")
	flags.DurationVar(&opts.approvalTTL, "confirmation-ttl", 10*time.Minute, "human confirmation lifetime")
	return flags, manifest
}
