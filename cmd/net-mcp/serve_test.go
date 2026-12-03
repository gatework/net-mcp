package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/bootstrap"
)

type testTokenTransport string

func (token testTokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	authed := r.Clone(r.Context())
	authed.Header.Set("Authorization", "Bearer "+string(token))
	return http.DefaultTransport.RoundTrip(authed)
}

func TestServeHTTP(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv(tokenEnv, "")
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	reader, log := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		err := serve(ctx, "test", []string{"--listen", "127.0.0.1:0"}, io.Discard, log)
		_ = log.CloseWithError(err)
		finished <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = reader.Close()
		if err := <-finished; !errors.Is(err, context.Canceled) {
			t.Errorf("serve exited: %v", err)
		}
	})
	startup, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(startup)
	if len(fields) != 10 || !strings.HasSuffix(fields[1], firemonEndpoint) || !strings.HasSuffix(fields[2], fabricEndpoint) ||
		!strings.HasSuffix(fields[3], wirelessEndpoint) || !strings.HasSuffix(fields[4], swteleEndpoint) ||
		!strings.HasSuffix(fields[5], baselineEndpoint) || !strings.HasSuffix(fields[6], netopsEndpoint) || fields[7] != "environment=default" {
		t.Fatalf("unexpected startup message: %q", startup)
	}
	path := filepath.Join(home, "data", "environments", "default", "tools", "net-mcp", "bearer-token")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(body))
	if token == "" || strings.Contains(startup, token) || !strings.Contains(startup, path) {
		t.Fatal("startup must expose the token location only")
	}
	url := fields[1]
	for _, tc := range []struct {
		url, origin, token string
		status             int
	}{
		{url, "", "", http.StatusUnauthorized},
		{url, "", "invalid-token", http.StatusUnauthorized},
		{url, "https://elsewhere.invalid", token, http.StatusForbidden},
		{fields[2], "", "", http.StatusUnauthorized},
		{fields[6], "", "", http.StatusUnauthorized},
		{fields[2], "https://elsewhere.invalid", token, http.StatusForbidden},
		{fields[4], "", "", http.StatusUnauthorized},
		{fields[5], "", "", http.StatusUnauthorized},
		{fields[5], "https://elsewhere.invalid", token, http.StatusForbidden},
		{fields[4], "https://elsewhere.invalid", token, http.StatusForbidden},
		{fields[3], "", "", http.StatusUnauthorized},
		{fields[3], "https://elsewhere.invalid", token, http.StatusForbidden},
		{strings.TrimSuffix(url, "firemon") + "unknown", "", token, http.StatusNotFound},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("got status %d, want %d", resp.StatusCode, tc.status)
		}
	}
	for _, tc := range []struct {
		module, url, foreignTool, foreignPrompt string
		prompts                                 int
	}{
		{"firemon", url, "fabric_status", "fabric_inspect", 6},
		{"fabric", fields[2], "firemon_search", "firemon_access", 5},
		{"wireless", fields[3], "swtele_locate", "swtele_endpoint", 5},
		{"swtele", fields[4], "wireless_find", "wireless_radio", 5},
		{"baseline", fields[5], "fabric_status", "fabric_inspect", 5},
		{"netops", fields[6], "fabric_status", "fabric_inspect", 4},
	} {
		t.Run(tc.module, func(t *testing.T) {
			checkEndpoint(ctx, t, tc.url, token, tc.module+"_", tc.foreignTool, tc.foreignPrompt, tc.prompts)
		})
	}
}

func checkEndpoint(ctx context.Context, t *testing.T, endpoint, token, prefix, foreignTool, foreignPrompt string, promptCount int) {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: testTokenTransport(token)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	var tools []string
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(tool.Name, prefix) {
			t.Fatalf("foreign tool %s", tool.Name)
		}
		tools = append(tools, tool.Name)
	}
	checkPrompts(ctx, t, cs, tools, prefix, promptCount)
	if prefix == "netops_" {
		callNetops(ctx, t, cs, "netops_settings_defaults", nil, "ok")
		callNetops(ctx, t, cs, "netops_locate", map[string]any{"target": "192.0.2.71"}, "partial")
	}
	if _, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: foreignPrompt}); err == nil {
		t.Fatalf("%s exposes %s", endpoint, foreignPrompt)
	}
	if reply, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: foreignTool}); err == nil && !reply.IsError {
		t.Fatalf("%s routed %s", endpoint, foreignTool)
	}
	handoff, arguments := "change_apply", map[string]any{"reference": strings.Repeat("a", 64)}
	collect, read := "collect", "settings_show"
	if prefix == "swtele_" {
		handoff, arguments = "inventory_sync", map[string]any{}
	}
	for _, tc := range []struct {
		suffix   string
		args     map[string]any
		contains string
	}{
		{handoff, arguments, "requires_operator"},
		{collect, map[string]any{}, "permission_denied"},
		{read, map[string]any{"environment": "other"}, "invalid_arguments"},
	} {
		reply, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: prefix + tc.suffix, Arguments: tc.args})
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Content) != 1 || !strings.Contains(reply.Content[0].(*mcp.TextContent).Text, tc.contains) {
			t.Fatalf("unexpected %s%s result: %v", prefix, tc.suffix, reply)
		}
	}
}

func TestEnvironmentBearerToken(t *testing.T) {
	t.Parallel()
	layout := bootstrap.Env{App: "net-mcp", Home: t.TempDir(), Environ: map[string]string{}}
	value, file, err := bearerToken(t.Context(), layout, "default")
	if err != nil {
		t.Fatal(err)
	}
	again, path, err := bearerToken(t.Context(), layout, "default")
	if err != nil || value == "" || value != again || file != path {
		t.Fatalf("token not reused: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("expected private token file")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bearerToken(t.Context(), layout, "default"); err == nil {
		t.Fatal("accepted readable token file")
	}
	layout.Environ[tokenEnv] = "managed-token"
	managed, source, err := bearerToken(t.Context(), layout, "default")
	if err != nil || managed != "managed-token" || source != tokenEnv {
		t.Fatal("cannot select managed token")
	}
}
