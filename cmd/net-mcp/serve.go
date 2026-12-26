package main

import (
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
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/operator"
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

var httpModules = []struct {
	path       string
	operations func(string, string) []operator.Operation
}{
	{firemonEndpoint, firemon.OperationsForEnvironment},
	{fabricEndpoint, fabric.OperationsForEnvironment},
	{wirelessEndpoint, wireless.OperationsForEnvironment},
	{swteleEndpoint, swtele.OperationsForEnvironment},
	{baselineEndpoint, baseline.OperationsForEnvironment},
	{netopsEndpoint, func(env, artifacts string) []operator.Operation {
		return scopeNetopsCatalog(suite.ForEnvironment(env, artifacts))
	}},
	{bamEndpoint, bamOperations},
}

// The suite supplies the native pagination handler and its per-request visibility
// context. Attach that context to the descriptor before exposing either transport.
func scopeNetopsCatalog(ops []operator.Operation) []operator.Operation {
	for i, op := range ops {
		if op.ID == "netops.describe" {
			ops[i] = op.WithCatalogScope(suite.WithVisibleOperations)
			break
		}
	}
	return ops
}

type serveOptions struct {
	listen, allow, policy, socket, origin, netdiscoConfig string
	retention, approvalTTL                                time.Duration
}

func serve(ctx context.Context, version string, args []string, out, log io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts serveOptions
	flags.StringVar(&opts.netdiscoConfig, "netdisco-config", "", "absolute path to the private Netdisco configuration")
	flags.StringVar(&opts.listen, "listen", defaultListen, "HTTP listener address")
	flags.StringVar(&opts.allow, "allow", "", "deployment permission ceiling")
	flags.StringVar(&opts.policy, "policy", "", "required access policy file")
	flags.StringVar(&opts.socket, "socket", "", "management socket")
	flags.StringVar(&opts.origin, "origin", "", "external HTTPS origin")
	flags.DurationVar(&opts.retention, "audit-retention", 180*24*time.Hour, "audit retention")
	flags.DurationVar(&opts.approvalTTL, "confirmation-ttl", 10*time.Minute, "human confirmation lifetime")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		paths := []string{"/mcp"}
		for _, module := range httpModules {
			paths = append(paths, module.path)
		}
		_, err = fmt.Fprintf(out, "net-mcp serve --policy FILE [--netdisco-config FILE] [--listen 127.0.0.1:8080] [--origin https://mcp.example.org] [--allow PERMISSIONS] [--socket PATH]\n使用当前 Gatework 环境，在 %s 提供 Streamable HTTP 服务。指定 --netdisco-config 后增加 %s。\n", strings.Join(paths, "、"), netdiscoEndpoint)
		return err
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 || opts.listen == "" || opts.policy == "" || opts.retention <= 0 || opts.approvalTTL <= 0 {
		return errors.New("net-mcp: 请用 serve --help 查看启动方式")
	}
	return opts.run(ctx, version, slog.New(slog.NewJSONHandler(log, nil)))
}

func (o serveOptions) run(ctx context.Context, version string, logger *slog.Logger) error {
	// Service accounts can supply the suite data root without a home directory.
	home, _ := os.UserHomeDir()
	layout := bootstrap.Env{App: "net-mcp", Home: home, Environ: bootstrap.Environ(os.Environ())}
	if layout.DataRoot() == "" {
		return errors.New("net-mcp: set HOME or GATEWORK_DATA_HOME for the service account")
	}
	profile, err := layout.ReadEnvironment(ctx, "", "")
	if err != nil {
		return err
	}
	name := layout.EnvironmentName(profile)
	artifacts := filepath.Join(layout.EnvironmentDir(name), "artifacts")
	// An absent default profile enables standalone file operations. Explicitly
	// selecting "default" would instead require an inventory configuration.
	var environment string
	if profile != nil {
		environment = name
	}
	policy, err := security.LoadPolicy(o.policy)
	if err != nil {
		return err
	}
	if policy.Environment() != name {
		return errors.New("net-mcp: policy environment mismatch")
	}
	ceiling, err := parseCeiling(o.allow)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(artifacts, 0700); err != nil {
		return fmt.Errorf("net-mcp: artifacts: %w", err)
	}
	dir := layout.ToolDir(name)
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
	return o.listenAndServe(ctx, modules, store, dir, name, logger)
}

func (o serveOptions) catalogs(version, environment, artifacts string, profile *bootstrap.Environment, ceiling map[string]bool, store *security.Store, logger *slog.Logger) (map[string]*server.Managed, error) {
	var inventory string
	if profile != nil {
		inventory = profile.Inventory
	}
	modules := map[string]*server.Managed{}
	limits := server.NewLimits()
	var changes bool
	for _, mod := range httpModules {
		m := strings.TrimPrefix(mod.path, "/mcp/")
		endpoint, err := server.NewManaged(m, version, inventory, o.policy, mod.operations(environment, artifacts), ceiling, store, logger, limits, cancelWithHTTPRequest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m, err)
		}
		modules[mod.path] = endpoint
		changes = changes || endpoint.SupportsChanges()
	}
	if (ceiling["deploy"] || ceiling["rollback"]) && !changes {
		return nil, errors.New("net-mcp: this build has no reviewed device executors; use the integrated suite build for managed changes")
	}
	if o.netdiscoConfig != "" {
		endpoint, err := o.netdiscoCatalog(version, inventory, ceiling, store, logger, limits)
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
	server.BindCatalogs(modules, environment, suite.Operations())
	return modules, nil
}

func (o serveOptions) listenAndServe(ctx context.Context, modules map[string]*server.Managed, store *security.Store, dir, name string, logger *slog.Logger) error {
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
	if o.socket == "" {
		o.socket = filepath.Join(dir, "control.sock")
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
	if modules[netdiscoEndpoint] != nil {
		urls = append(urls, "http://"+listener.Addr().String()+netdiscoEndpoint)
	}
	logger.InfoContext(ctx, "listening", slog.Any("endpoints", urls), slog.String("environment", name), slog.String("socket", o.socket))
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
					logger.ErrorContext(ctx, "audit retention failed")
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}
