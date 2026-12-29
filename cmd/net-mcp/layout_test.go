package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
)

func TestManagedLayoutGateway(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mcp-layout-") //nolint:usetesting // Use a short private path within Darwin's Unix socket limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	for _, k := range []string{"GATEWORK_DEPLOY_ENV_FILE", "GATEWORK_LOG_LEVEL", "NET_MCP_CONFIG", "NET_MCP_CONTROL_SOCKET"} {
		t.Setenv(k, "")
	}
	base := filepath.Join(root, "environments", "lab")
	conf := filepath.Join(base, "config")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):    "layout_version: 4\n",
		filepath.Join(conf, "environment.yml"): "inventory: devices.yml\n",
		filepath.Join(conf, "devices.yml"):     "devices: []\n",
		filepath.Join(conf, "net-mcp.yml"):     "version: 1\npolicy: policy.yml\n",
		filepath.Join(conf, "policy.yml"):      fmt.Sprintf("environment: lab\nmaintainers: ['%d']\nactors:\n  alice: [{role: viewer, modules: [fabric,bam]}]\n", os.Geteuid()),
	} {
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkStdioEnvironment(); err == nil {
		t.Fatal("stdio accepted an uninitialized deployment manifest")
	}
	want := filepath.Join(base, "run", "net-mcp", "control.sock")
	sock, err := defaultControlPath(t.Context())
	if err != nil || sock != want {
		t.Fatalf("control path %q, err %v", sock, err)
	}
	for _, option := range []string{"--socket", "--policy", "--netdisco-config", "--bindings"} {
		err := serve(t.Context(), "test", []string{option, filepath.Join(root, "unsafe")}, io.Discard, io.Discard)
		if err == nil {
			t.Fatalf("service accepted external %s", option)
		}
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 1 {
		t.Fatalf("preflight wrote state: %v, %v", entries, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	reader, log := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := serve(ctx, "test", []string{"--listen", "127.0.0.1:0"}, io.Discard, log)
		_ = log.CloseWithError(err)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = reader.Close()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("serve: %v", err)
		}
	})
	lines := bufio.NewReader(reader)
	line, err := lines.ReadString('\n')
	if err != nil || !strings.Contains(line, "listening") || !strings.Contains(line, "http://127.0.0.1:") {
		t.Fatalf("startup %q %v", line, err)
	}
	if strings.Count(line, `"environment"`) != 1 || strings.Contains(line, root) {
		t.Fatalf("unexpected diagnostic metadata: %q", line)
	}
	go func() { _, _ = io.Copy(io.Discard, lines) }()
	for _, name := range []string{"data/security/net-mcp/security.sqlite", "data/security/net-mcp/security.sqlite.serve.lock", "artifacts", "run/net-mcp/control.sock"} {
		if _, err := os.Stat(filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkStdioEnvironment(); err == nil {
		t.Fatal("stdio accepted service data root")
	}
	if _, _, err := controlOptions(ctx, []string{"token", "list", "--socket", filepath.Join(root, "foreign.sock")}, true); err == nil {
		t.Fatal("control client accepted nonexistent socket")
	}
	fixtureToken(t, sock, "alice")
}

func TestControlHelpDoesNotRequireInstallation(t *testing.T) {
	t.Setenv("NET_MCP_CONTROL_SOCKET", "")
	for _, args := range [][]string{
		{"token", "list", "--help"},
		{"--json", "change", "approve", "-h"},
		{"audit", "show", "--help", "--format=json"},
	} {
		if !standaloneCommand(args) {
			t.Errorf("help requires service configuration: %q", args)
		}
	}
	if standaloneCommand([]string{"token", "issue", "--actor", "--help"}) {
		t.Fatal("flag value was mistaken for help")
	}
}

func TestExplicitClientSocket(t *testing.T) {
	t.Setenv("NET_MCP_CONTROL_SOCKET", "")
	t.Setenv("GATEWORK_HOME", filepath.Join(t.TempDir(), "unrelated"))
	dir := controlTestDirectory(t)
	sock := filepath.Join(dir, "control.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	args := []string{"token", "list", "--socket", sock}
	if !standaloneCommand(append([]string{"--json"}, args...)) || standaloneCommand([]string{"serve", "--socket", sock}) {
		t.Fatal("explicit endpoint must be limited to control clients")
	}
	if _, got, err := controlOptions(t.Context(), args, false); err != nil || got != sock {
		t.Fatalf("explicit administration failed: %q %v", got, err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(sock, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NET_MCP_CONTROL_SOCKET", alias)
	if _, _, err := controlOptions(t.Context(), args[:2], false); err == nil {
		t.Fatal("administration through a symlink")
	}
	if err := os.Chmod(dir, 0720); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlOptions(t.Context(), args, false); err == nil {
		t.Fatal("administration through a group-writable directory")
	}
}

func TestControlPathRejectsLongSocket(t *testing.T) {
	t.Parallel()
	env := bootstrap.Env{App: "net-mcp", Environ: map[string]string{"GATEWORK_HOME": filepath.Join(t.TempDir(), strings.Repeat("a", 120))}}
	if _, err := controlPath(env, "default", ""); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("got %v", err)
	}
}

func TestServiceCredentials(t *testing.T) {
	dir := controlTestDirectory(t)
	root := filepath.Join(dir, "home")
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	test := []struct {
		name string
		ok   bool
	}{
		{"home/environments/lab/secrets/deploy.env", true},
		{"service-volume/private.env", true},
		{"home/environments/other/secrets/deploy.env", false},
		{"home/environments/lab/config/deploy.env", false},
	}
	for _, tc := range test {
		path := filepath.Join(dir, tc.name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0400); err != nil {
			t.Fatal(err)
		}
		if err := checkDeploymentFile(processLayout(), path); (err == nil) != tc.ok {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
}
