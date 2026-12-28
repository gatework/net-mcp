package querycli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func configFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runJSON(t *testing.T, name string, want int, argv ...string) object {
	t.Helper()
	var out, diag bytes.Buffer
	got := Run(t.Context(), name, argv, &out, &diag)
	var doc object
	if got != want || json.Unmarshal(out.Bytes(), &doc) != nil || doc["schema"] != term.OperationSchema || doc["result_version"] != float64(1) || doc["request_id"] == nil || doc["request_id"] == "" || doc["operation"] == nil {
		t.Fatalf("%s %v: exit %d, stdout %s, stderr %s", name, argv, got, out.String(), diag.String())
	}
	if strings.Contains(diag.String()+out.String(), "fixture-secret") {
		t.Fatal("sensitive value in CLI output")
	}
	return doc
}

func TestQueryJSONContract(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"netdisco", "zabbix", "net-mcp"} {
		for _, tc := range []struct {
			args           string
			code           int
			status, schema string
		}{
			{"--version --json-contract=v1 --json", term.ExitOK, "ok", "cli.version.v1"},
			{"--json-contract v1 --format=json --help", term.ExitOK, "ok", "cli.help.v1"},
			{"--json-contract=v1 bad-command --json", term.ExitUsage, "error", "cli.query.error.v1"},
		} {
			var out bytes.Buffer
			code := Run(t.Context(), name, strings.Fields(tc.args), &out, io.Discard)
			var doc object
			if code != tc.code || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc) != 6 || doc["status"] != tc.status || doc["schema"] != tc.schema {
				t.Errorf("%s %s: code %d, output %s", name, tc.args, code, &out)
			}
		}
		runJSON(t, name, term.ExitUsage, "--json-contract=v3", "--json", "--help")
	}
}

func TestJSONUsage(t *testing.T) {
	t.Parallel()
	for _, argv := range []string{
		"host get --json", "traffic --host-id 1 --item-id 3 --from 0 --json", "traffic --host-id 1 --item-id 3 --from 0 --till 1 --since 1h --json", "traffic batch --host-id 9 --item-ids 2,2 --json",
		"host --invalid-arg fixture-secret --format=json", "bad-command --json",
		"host bad-command --format json", "host get --profile= --host-id 9 --json", "host get --host-id 9 --json --format=text",
	} {
		doc := runJSON(t, "zabbix", term.ExitUsage, strings.Fields(argv)...)
		if doc["status"] != "invalid" || issueCode(doc) != "invalid_arguments" {
			t.Error(argv, doc)
		}
	}
	doc := runJSON(t, "zabbix", term.ExitOK, "host", "get", "--help", "--json")
	if doc["operation"] != "cli.help" {
		t.Error(doc)
	}
	version := runJSON(t, "zabbix", term.ExitOK, "--version", "--json")
	if version["operation"] != "cli.version" {
		t.Error(version)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	if code := Run(ctx, "zabbix", []string{"host", "get", "--host-id", "9", "--json"}, &out, io.Discard); code != term.ExitInterrupted || !strings.Contains(out.String(), "interrupted") {
		t.Fatalf("%d %s", code, out.String())
	}
}

func TestVersionBeforeInstallation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uninitialized")
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_MODULE", "")
	for _, name := range []string{"net-mcp", "netdisco", "zabbix"} {
		for _, args := range [][]string{{"--version"}, {"--json", "--version"}, {"--version", "--format=json"}} {
			var out, diag bytes.Buffer
			if code := Start(name, args, &out, &diag); code != term.ExitOK || out.Len() != 0 || diag.Len() != 0 {
				t.Fatalf("%s %q unexpectedly read configuration: %d %s %s", name, args, code, &out, &diag)
			}
		}
	}
	if os.Getenv("GATEWORK_MODULE") != "" {
		t.Fatal("version should not bind the process environment")
	}
}

func TestRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ bin, argv, id string }{
		{"netdisco", "report port portserrordisabled --limit 2", "netdisco.report.port.portserrordisabled"},
		{"netdisco", "port nodes --device 192.0.2.1 --port Eth1", "netdisco.port.nodes"},
		{"netdisco", "refresh --device sw1 --port Eth1 --since 60m", "netdisco.refresh"},
		{"zabbix", "traffic batch --host-id 1 --item-ids 3,4 --from 0 --till 1", "zabbix.traffic.batch"},
		{"zabbix", "model --collection-id a", "zabbix.model"},
		{"net-mcp", "diagnose port --device sw1 --port Eth1 --since 1h", "assurance.port.observe"},
		{"net-mcp", "diagnose endpoint --mac 00:11:22:33:44:55", "assurance.endpoint.locate"},
		{"net-mcp", "evidence list --module zabbix", "zabbix.collections"},
		{"net-mcp", "evidence show --module netdisco --collection-id a", "netdisco.model"},
		{"net-mcp", "evidence compare --collection-id a --other-id b", "assurance.compare"},
		{"net-mcp", "query assurance refresh --device sw1 --port Eth1", "assurance.refresh"},
	} {
		in := new(invocation)
		root := in.command(tc.bin)
		root.SetArgs(strings.Fields(tc.argv))
		root.SetOut(io.Discard)
		if _, err := cli.Execute(t.Context(), root); err != nil || in.op.ID != tc.id {
			t.Errorf("%s %s got %s %v", tc.bin, tc.argv, in.op.ID, err)
		}
		if tc.id == "zabbix.traffic.batch" {
			items, _ := in.args["item_ids"].([]string)
			if !slices.Equal(items, []string{"3", "4"}) || in.args["from"] != int64(0) {
				t.Error(in.args)
			}
		}
	}
}

func TestDirectAndConfig(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/object/device/192.0.2.10" || r.Header.Get("Authorization") != "Bearer fixture-secret" {
			t.Error("unexpected provider request")
		}
		_, _ = io.WriteString(w, `{"ip":"192.0.2.10","name":"leaf"}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	t.Setenv("GATEWORK_LOG_LEVEL", "info")
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(dir, "data"))
	inv := configFile(t, dir, "devices.yml", "devices:\n  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}\n")
	configFile(t, dir, "nd.yml", "environment: lab\nurl: "+srv.URL+"\nscope: ['site=west']\ninventory: "+inv+"\nread_token: fixture-secret\n")
	path := configFile(t, dir, "net-mcp.yml", "version: 1\nnetdisco: nd.yml\n")
	t.Setenv("NET_MCP_CONFIG", path)
	for _, op := range []string{"show", "validate"} {
		doc := runJSON(t, "net-mcp", term.ExitOK, "config", op, "--json")
		if strings.Contains(fmt.Sprint(doc), dir) || strings.Contains(fmt.Sprint(doc), srv.URL) {
			t.Fatal("private config was exposed")
		}
	}
	doc := runJSON(t, "netdisco", term.ExitOK, "device", "get", "--device", "192.0.2.10", "--json")
	if doc["operation"] != "netdisco.device.get" || !strings.Contains(fmt.Sprint(doc), "leaf") {
		t.Fatal(doc)
	}
	var out, diag bytes.Buffer
	argv := []string{"query", "netdisco", "device", "get", "--device", "192.0.2.10", "--format=json", "--config", path}
	if code := Run(t.Context(), "net-mcp", argv, &out, &diag); code != term.ExitOK || !json.Valid(out.Bytes()) || !strings.Contains(diag.String(), "netdisco.device.get") || strings.Contains(diag.String(), "192.0.2.10") {
		t.Fatalf("%d %s %s", code, out.String(), diag.String())
	}
	runJSON(t, "net-mcp", term.ExitUsage, append(argv, "--profile", "unknown")...)
	runJSON(t, "netdisco", term.ExitError, "port", "nodes", "--device", "192.0.2.10", "--port", "Eth1", "--json")
	if calls.Load() != 2 {
		t.Error("unexpected direct provider call count", calls.Load())
	}
}

func TestProfileStreamableHTTP(t *testing.T) {
	var called atomic.Int32
	server := mcp.NewServer(&mcp.Implementation{Name: "fixture", Version: "test"}, nil)
	server.AddTool(&mcp.Tool{Name: "zabbix_host_get", InputSchema: object{"type": "object"}}, func(_ context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		called.Add(1)
		var args object
		if json.Unmarshal(request.Params.Arguments, &args) != nil || len(args) != 1 || args["host_id"] != "101" {
			t.Error("wrong arguments", args)
		}
		doc := success("zabbix.host.get", object{"host_id": "101", "host": "leaf", "name": "leaf", "collecting": true, "maintenance": "0"})
		if called.Load() > 1 {
			doc = term.OperationDocument("zabbix.host.get", "service-request", doc)
		}
		return &mcp.CallToolResult{StructuredContent: doc, Content: []mcp.Content{&mcp.TextContent{Text: "fixture-secret"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/lab/mcp/zabbix" || r.Header.Get("Authorization") != "Bearer fixture-secret" {
			t.Error("wrong path or token")
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("NET_MCP_CONFIG", configFile(t, t.TempDir(), "net-mcp.yml", "version: 1\nnetdisco: missing.yml\nprofiles:\n  lab: "+srv.URL+"/lab/\n"))
	t.Setenv("NET_MCP_BEARER_TOKEN", "fixture-secret")
	t.Setenv("GATEWORK_LOG_LEVEL", "debug")
	argv := []string{"host", "get", "--host-id", "101", "--format", "json", "--profile", "lab"}
	doc := runJSON(t, "zabbix", term.ExitOK, argv...)
	if doc["operation"] != "zabbix.host.get" || !strings.Contains(fmt.Sprint(doc), "leaf") {
		t.Fatal(doc)
	}
	doc = runJSON(t, "zabbix", term.ExitOK, append(argv, "--json-contract=v2")...)
	if doc["request_id"] != "service-request" {
		t.Fatal("lost server request identity", doc)
	}
	var out bytes.Buffer
	if Run(t.Context(), "zabbix", append(argv, "--json-contract=v1"), &out, io.Discard) != term.ExitOK {
		t.Fatal(&out)
	}
	var legacy object
	if json.Unmarshal(out.Bytes(), &legacy) != nil || len(legacy) != 6 || legacy["schema"] != "zabbix.host.get.v1" || legacy["status"] != "ok" {
		t.Fatal(&out)
	}
	t.Setenv("NET_MCP_BEARER_TOKEN", "")
	runJSON(t, "zabbix", term.ExitUsage, argv...)
	if called.Load() != 3 {
		t.Error(called.Load())
	}
}

func TestProfileRefusesRedirect(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/redirect" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	t.Setenv("NET_MCP_CONFIG", configFile(t, t.TempDir(), "net-mcp.yml", "version: 1\nprofiles:\n  lab: "+srv.URL+"\n"))
	t.Setenv("NET_MCP_BEARER_TOKEN", "fixture-secret")
	runJSON(t, "net-mcp", term.ExitOK, "config", "validate", "--json")
	runJSON(t, "net-mcp", term.ExitError, "diagnose", "endpoint", "--ip", "192.0.2.10", "--profile", "lab", "--json")
	// The SDK can probe server/discover before trying the older initialize handshake.
	if calls.Load() == 0 {
		t.Fatal("profile was never consulted")
	}
}

func TestQueryExitCodes(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]int{
		"ok": term.ExitOK, "error": term.ExitError, "findings": term.ExitFindings,
		"partial": term.ExitUndecided, "incomplete": term.ExitUndecided, "needs_review": term.ExitUndecided,
	} {
		if got := exitCode(status, ""); got != want {
			t.Errorf("%s exit = %d, want %d", status, got, want)
		}
	}
}

func TestInvalidRemoteReply(t *testing.T) {
	t.Parallel()
	in := new(invocation)
	in.op.ID = "zabbix.host.get"
	in.op.OutputSchema = operator.ResultSchema()
	v2 := func(field string, value any) *mcp.CallToolResult {
		doc := term.OperationDocument(in.op.ID, "query-1", success(in.op.ID, object{}))
		doc[field] = value
		return &mcp.CallToolResult{StructuredContent: doc}
	}
	if _, err := in.validateReply(v2("result_version", 1)); err != nil {
		t.Fatal(err)
	}
	for _, reply := range []*mcp.CallToolResult{
		nil, {Content: []mcp.Content{&mcp.TextContent{Text: "provider error"}}},
		v2("operation", "other.tool"), v2("result_version", 2),
		v2("request_id", ""), v2("status", "denied"), v2("status", "unknown"),
		{StructuredContent: success("other.tool", object{})},
		{StructuredContent: success("zabbix.host.get", object{}), IsError: true},
	} {
		if _, err := in.validateReply(reply); err == nil {
			t.Error("invalid reply accepted")
		}
	}
}

func TestManagedDiagnosticMetadata(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("GATEWORK_LOG_LEVEL", "info")
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	t.Setenv("NET_MCP_CONFIG", "")
	conf := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	configFile(t, root, "gatework.yml", "layout_version: 3\nlogging: {file: {enabled: true}}\n")
	configFile(t, conf, "net-mcp.yml", "version: 1\nprofiles: {test: https://example.test}\n")
	logs := filepath.Join(filepath.Dir(conf), "logs", "net-mcp")
	for _, action := range []string{"config show", "evidence list"} {
		var out, diag bytes.Buffer
		code := Run(t.Context(), "net-mcp", strings.Fields(action+" --json"), &out, &diag)
		var row object
		if json.Unmarshal(diag.Bytes(), &row) != nil || !json.Valid(out.Bytes()) || row["environment"] != "lab" ||
			row["module"] != "net-mcp" || row["exit_code"] != float64(code) || row["request_id"] == nil || row["request_id"] == "" || row["duration_ms"] == nil {
			t.Fatalf("%s: exit %d: %s / %s", action, code, &out, &diag)
		}
		if action == "config show" {
			if _, err := os.Stat(logs); !os.IsNotExist(err) || code != term.ExitOK {
				t.Fatalf("inspection wrote logs or failed: %d %v", code, err)
			}
			continue
		}
		entries, err := os.ReadDir(logs)
		if err != nil || len(entries) != 1 {
			t.Fatal("unexpected diagnostic files", entries, err)
		}
		body, err := os.ReadFile(filepath.Join(logs, entries[0].Name()))
		if err != nil || !bytes.Equal(body, diag.Bytes()) {
			t.Fatal("stderr and file disagree", err)
		}
	}
}

func TestQueryOutcomeCompatibility(t *testing.T) {
	t.Parallel()
	for _, status := range term.Statuses() {
		doc := term.OperationDocument("fixture.query", "request", success("fixture.query", nil))
		doc["status"] = status
		var out bytes.Buffer
		if code := emit(&out, io.Discard, true, false, doc); code != term.ExitStatus(status) {
			t.Fatal(status, code)
		}
		var got object
		if json.Unmarshal(out.Bytes(), &got) != nil || got["status"] != status || got["request_id"] != "request" {
			t.Fatal(&out)
		}
		if status == "partial" && emit(io.Discard, io.Discard, true, true, doc) != term.ExitUndecided {
			t.Fatal("legacy partial exit changed")
		}
	}
	bad := term.OperationDocument("fixture.query", "request", success("fixture.query", make(chan int)))
	var out bytes.Buffer
	if emit(&out, io.Discard, true, false, bad) != term.ExitError || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "invalid_result") {
		t.Fatal(&out)
	}
}
