package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testTokenTransport string

func (token testTokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	authed := r.Clone(r.Context())
	authed.Header.Set("Authorization", "Bearer "+string(token))
	return http.DefaultTransport.RoundTrip(authed)
}

func managedFixture(t *testing.T) (string, string) {
	t.Helper()
	return startManagedFixture(t, false)
}

func startManagedFixture(t *testing.T, configured bool) (string, string) {
	t.Helper()
	return startGatewayFixture(t, configured, "")
}

func startGatewayFixture(t *testing.T, configured bool, ndURL string) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	conf := filepath.Join(home, "conf")
	t.Setenv("GATEWORK_CONFIG_HOME", conf)
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv("NET_MCP_BEARER_TOKEN", "legacy-shared")
	if configured {
		if err := os.MkdirAll(conf, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"netops.yml":  "environments:\n  default: {inventory: devices.yml}\n",
			"devices.yml": "devices: []\n",
		} {
			if err := os.WriteFile(filepath.Join(conf, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	dir, err := os.MkdirTemp("/tmp", "nmcp-http-") //nolint:usetesting // Darwin socket addresses have a 104 byte limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	config := filepath.Join(home, "policy.yml")
	policy := fmt.Sprintf("environment: default\nmaintainers: ['%d']\nactors:\n  west: [{role: viewer, modules: [fabric], scope: [site=west]}]\n  alice: [{role: viewer, modules: [fabric,bam]}]\n  bob: [{role: admin, modules: [firemon,fabric,wireless,swtele,baseline,netops,bam]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}]\n", os.Geteuid())
	allow := "collect,plan,verify,operator_cli,save,sensitive_read,watch," + allFabricFields
	var extra []string
	if ndURL != "" {
		ndFile(t, filepath.Join(conf, "devices.yml"), ndInventory)
		path := ndFile(t, filepath.Join(conf, "netdisco.yml"), "environment: default\nurl: "+ndURL+"\nread_token: integration-reader-token\n"+ndDiscovery)
		extra = []string{"--netdisco-config", path}
		allow += ",discover"
		policy += fmt.Sprintf("  operator: [{role: admin, modules: [netdisco], permissions: [online_read, sensitive_read, discover]}]\nusers: {'%d': operator}\n", os.Geteuid())
		policy = strings.ReplaceAll(policy, "netops,bam]", "netops,bam,netdisco]")
	}
	if err = os.WriteFile(config, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	reader, log := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		args := []string{"--listen", "127.0.0.1:0", "--socket", socket, "--policy", config, "--allow", allow}
		err := serve(ctx, "test", append(args, extra...), io.Discard, log)
		_ = log.CloseWithError(err)
		finished <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = reader.Close()
		if err := <-finished; !errors.Is(err, context.Canceled) {
			t.Errorf("serve exit: %v", err)
		}
	})
	buffer := bufio.NewReader(reader)
	line, err := buffer.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, buffer) }()
	if !json.Valid([]byte(line)) {
		t.Fatalf("invalid startup log %s", line)
	}
	base := regexp.MustCompile(`http://127\.0\.0\.1:[0-9]+`).FindString(line)
	if base == "" {
		t.Fatalf("missing endpoint URL: %s", line)
	}
	for _, e := range httpModules {
		if !strings.Contains(line, base+e.path) {
			t.Fatalf("startup missing %s", e.path)
		}
	}
	return base, socket
}

func fixtureToken(t *testing.T, socket, actor string, flags ...string) controlReply {
	t.Helper()
	var buf bytes.Buffer
	if actor == "bob" && len(flags) == 0 {
		for field := range strings.SplitSeq(allFabricFields, ",") {
			flags = append(flags, "--field", field)
		}
	}
	args := append([]string{"token", "issue", "--socket", socket, "--actor", actor}, flags...)
	if err := runControl(t.Context(), args, &buf); err != nil {
		t.Fatal(err)
	}
	var reply controlReply
	if err := json.Unmarshal(buf.Bytes(), &reply); err != nil || reply.Secret == "" || reply.Token == nil {
		t.Fatal("missing issued credential")
	}
	return reply
}

func serveStatus(t *testing.T, url, token, origin string, want int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("HTTP %s got %d want %d", url, resp.StatusCode, want)
	}
}

func testSession(t *testing.T, url, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "fixture", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: testTokenTransport(token)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func sessionNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	var names []string
	for tool, err := range session.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
	}
	return names
}

func TestServeHTTP(t *testing.T) {
	base, socket := managedFixture(t)
	alice := fixtureToken(t, socket, "alice")
	bob := fixtureToken(t, socket, "bob")
	for _, m := range httpModules {
		serveStatus(t, base+m.path, "", "", http.StatusUnauthorized)
		serveStatus(t, base+m.path, bob.Secret, "https://foreign.invalid", http.StatusForbidden)
	}
	serveStatus(t, base+bamEndpoint, "legacy-shared", "", http.StatusUnauthorized)
	serveStatus(t, base+swteleEndpoint, alice.Secret, "", http.StatusForbidden)
	reader := testSession(t, base+bamEndpoint, alice.Secret)
	admin := testSession(t, base+bamEndpoint, bob.Secret)
	readerTools, adminTools := sessionNames(t, reader), sessionNames(t, admin)
	if !slices.Contains(readerTools, "bam_ip_refresh") || !slices.Contains(readerTools, "bam_ip") || slices.Contains(readerTools, "bam_deploy") || !slices.Contains(adminTools, "bam_deploy") {
		t.Fatalf("unexpected BAM catalogs for reader=%v admin=%v", readerTools, adminTools)
	}
	call := &mcp.CallToolParams{Name: "bam_deploy", Arguments: map[string]any{}}
	if r, err := reader.CallTool(t.Context(), call); err == nil && !r.IsError {
		t.Fatal("direct call reached administrative provider")
	}
	if r, err := admin.CallTool(t.Context(), call); err != nil || r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, "requires_operator") {
		t.Fatal("missing admin handoff", err)
	}
	for _, m := range httpModules {
		t.Run(strings.TrimPrefix(m.path, "/mcp/"), func(t *testing.T) {
			cs := testSession(t, base+m.path, bob.Secret)
			names := sessionNames(t, cs)
			if len(names) == 0 {
				t.Fatal("empty administrator catalog")
			}
			for _, name := range names {
				if !strings.HasPrefix(name, strings.TrimPrefix(m.path, "/mcp/")+"_") {
					t.Fatalf("foreign tool %s", name)
				}
			}
		})
	}
	limited := fixtureToken(t, socket, "bob", "--module", "bam", "--permission", "read")
	serveStatus(t, base+fabricEndpoint, limited.Secret, "", http.StatusForbidden)
	catalog := sessionNames(t, testSession(t, base+bamEndpoint, limited.Secret))
	if !slices.Contains(catalog, "bam_ip") || slices.Contains(catalog, "bam_ip_refresh") || slices.Contains(catalog, "bam_deploy") {
		t.Fatal("token limits did not narrow the admin catalog")
	}
	var audit bytes.Buffer
	if err := runControl(t.Context(), []string{"audit", "list", "--socket", socket, "--actor", "alice"}, &audit); err != nil {
		t.Fatal(err)
	}
	var recorded controlReply
	if err := json.Unmarshal(audit.Bytes(), &recorded); err != nil || strings.Contains(audit.String(), alice.Secret) {
		t.Fatal("invalid or unredacted audit response")
	}
	found := false
	for _, event := range recorded.Events {
		if event.TokenID == alice.Token.ID && event.Module == "bam" && event.Operation == "bam.deploy" && event.Decision == "denied" && event.Code == "permission_denied" && event.RequestID != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing actor, token and request link for forbidden direct call")
	}
	if err := runControl(t.Context(), []string{"token", "revoke", "--socket", socket, "--id", alice.Token.ID}, io.Discard); err != nil {
		t.Fatal(err)
	}
	serveStatus(t, base+bamEndpoint, alice.Secret, "", http.StatusUnauthorized)
}
