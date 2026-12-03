package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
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
	{netopsEndpoint, suite.ForEnvironment},
}

func serve(ctx context.Context, version string, args []string, out, log io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	address := flags.String("listen", defaultListen, "HTTP listener address")
	allow := flags.String("allow", "", "explicitly enable collect,plan,verify")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		var paths []string
		for _, module := range httpModules {
			paths = append(paths, module.path)
		}
		_, err = fmt.Fprintf(out, "net-mcp serve [--listen 127.0.0.1:8080] [--allow collect,plan,verify]\n使用当前 Gatework 环境，在 %s 提供 Streamable HTTP 服务。\n", strings.Join(paths, "、"))
		return err
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 || *address == "" {
		return errors.New("net-mcp: 请用 serve --help 查看启动方式")
	}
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
	endpoints, err := moduleEndpoints(version, environment, artifacts, *allow)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(artifacts, 0o700); err != nil {
		return fmt.Errorf("net-mcp: artifacts: %w", err)
	}
	token, source, err := bearerToken(ctx, layout, name)
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", *address)
	if err != nil {
		return fmt.Errorf("net-mcp: listen: %w", err)
	}
	var urls []string
	for _, module := range httpModules {
		urls = append(urls, "http://"+listener.Addr().String()+module.path)
	}
	if _, err := fmt.Fprintf(log, "net-mcp %s  environment=%s  artifacts=%s  token=%s\n", strings.Join(urls, " "), name, artifacts, source); err != nil {
		return errors.Join(err, listener.Close())
	}
	return serveHTTP(ctx, listener, moduleHandler(endpoints, token))
}

func moduleEndpoints(version, environment, artifacts, grants string) (map[string]*mcp.Server, error) {
	endpoints := make(map[string]*mcp.Server, len(httpModules))
	for _, module := range httpModules {
		s, err := server.New(version, module.operations(environment, artifacts), grants)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", module.path, err)
		}
		endpoints[module.path] = s
	}
	return endpoints, nil
}

func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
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
