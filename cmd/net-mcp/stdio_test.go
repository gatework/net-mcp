package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops-cli/suite"
)

// Integration tests initialize the full suite catalog, including under the race detector.
const transportTestTimeout = 2 * time.Minute

func TestStdio(t *testing.T) {
	if os.Getenv("GATEWORK_TEST_MCP_CHILD") == "1" {
		var flags []string
		if grants := os.Getenv("GATEWORK_TEST_MCP_GRANTS"); grants != "" {
			flags = []string{"--allow", grants}
		}
		if catalog := os.Getenv("GATEWORK_TEST_MCP_CATALOG"); catalog != "" {
			flags = append(flags, "--catalog", catalog)
		}
		if err := run(context.Background(), flags, os.Stdout); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}

	ctx, s, home := dialFixture(t, "")
	var names, want []string
	for item, err := range s.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if item.InputSchema == nil || item.OutputSchema == nil {
			t.Fatalf("missing schemas for %s", item.Name)
		}
		checkToolContract(t, item)
		names = append(names, item.Name)
	}
	for _, forbidden := range []string{"swtele_watch", "swtele_collect", "swtele_devices_live", "swtele_health_collect", "swtele_ledger_build", "swtele_ledger_backfill"} {
		if slices.Contains(names, forbidden) {
			t.Errorf("operator-only tool %s exposed", forbidden)
		}
	}
	catalog, closeCatalog := suite.Session()
	defer closeCatalog()
	for _, op := range catalog {
		switch op.ID {
		case "baseline.cache.import", "fabric.cache.import", "wireless.cache.import", "swtele.cache.import":
			continue // Publishing local command files requires a human operator.
		}
		want = append(want, strings.ReplaceAll(op.ID, ".", "_"))
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("registered %d of %d tools", len(names), len(want))
	}
	checkPrompts(ctx, t, s, names, "", 35)
	for _, tc := range []struct {
		name    string
		args    map[string]any
		status  string
		isError bool
	}{
		{"fabric_change_apply", map[string]any{"reference": strings.Repeat("a", 64)}, "requires_operator", false},
		{"swtele_refresh", map[string]any{"select": []string{"id=leaf"}}, "denied", true},
		{"netops_locate", map[string]any{"target": "192.0.2.50", "environment": "test"}, "partial", false},
		{"netops_diagnose", map[string]any{"target": "192.0.2.50", "environment": "test"}, "partial", false},
		{"netops_diagnose", map[string]any{"target": "192.0.2.50", "collect": true}, "invalid", true},
		{"netops_locate", map[string]any{"target": "192.0.2.50", "script": "input"}, "invalid", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
			if err != nil {
				t.Fatal(err)
			}
			result, ok := got.StructuredContent.(map[string]any)
			if tc.name == "swtele_refresh" && !strings.Contains(got.Content[0].(*mcp.TextContent).Text, "permission_denied") {
				t.Fatal("watch did not require the collect grant")
			}
			if !ok || result["status"] != tc.status || got.IsError != tc.isError {
				t.Fatalf("got status=%v isError=%t, wanted %s %t", result["status"], got.IsError, tc.status, tc.isError)
			}
		})
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("read or handoff changed home: %v %v", entries, err)
	}
}

func checkPrompts(ctx context.Context, t *testing.T, session *mcp.ClientSession, tools []string, prefix string, count int) {
	t.Helper()
	checkGuideTools(t, "initialize", session.InitializeResult().Instructions, tools)
	seen := map[string]bool{}
	for prompt, err := range session.Prompts(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if seen[prompt.Name] || !strings.HasPrefix(prompt.Name, prefix) {
			t.Fatalf("unexpected prompt %s", prompt.Name)
		}
		seen[prompt.Name] = true
		if len(prompt.Arguments) != 1 {
			t.Fatalf("%s: missing workflow input", prompt.Name)
		}
		res, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
			Name: prompt.Name, Arguments: map[string]string{prompt.Arguments[0].Name: "lab-fixture"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Messages) != 2 || !strings.Contains(res.Messages[1].Content.(*mcp.TextContent).Text, "lab-fixture") {
			t.Fatalf("%s: missing workflow or supplied input", prompt.Name)
		}
		checkGuideTools(t, prompt.Name, res.Messages[0].Content.(*mcp.TextContent).Text, tools)
	}
	if len(seen) != count {
		t.Fatalf("got %d prompts, want %d: %v", len(seen), count, seen)
	}
}

var guideToolName = regexp.MustCompile(`(firemon|fabric|wireless|swtele|baseline|bam|netops)_[a-z0-9_-]+`)

func checkGuideTools(t *testing.T, name, guide string, tools []string) {
	t.Helper()
	used := guideToolName.FindAllString(guide, -1)
	if len(used) == 0 {
		t.Fatalf("%s names no tools", name)
	}
	for _, tool := range used {
		if !slices.Contains(tools, tool) {
			t.Fatalf("%s refers to missing tool %s", name, tool)
		}
	}
}

// Read the whole subprocess stream, including output emitted during shutdown.
// An SDK client may close its reader immediately after the last valid reply.
func TestStdioWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	config := filepath.Join(home, "bam.yml")
	if err := os.WriteFile(config, []byte("bam: {url: https://bam.example.test, configuration_id: 1}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestStdio$")
	child.Dir = home
	child.Env = []string{"HOME=" + home, "BAM_CONFIG=" + config, "GATEWORK_TEST_MCP_CHILD=1", "GATEWORK_LOG_LEVEL=info"}
	var diagnostics bytes.Buffer
	child.Stderr = &diagnostics
	pipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = pipe.Close()
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	request := func(id int, method, params string) map[string]any {
		t.Helper()
		if _, writeErr := fmt.Fprintf(pipe, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":%q,\"params\":%s}\n", id, method, params); writeErr != nil {
			t.Fatal(writeErr)
		}
		if !scanner.Scan() {
			t.Fatalf("missing reply %d: %v", id, scanner.Err())
		}
		var reply struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Result  map[string]any `json:"result"`
		}
		if json.Unmarshal(scanner.Bytes(), &reply) != nil || reply.JSONRPC != "2.0" || reply.ID != id || reply.Result == nil {
			t.Fatalf("expected MCP reply %d, got %.256q", id, scanner.Text())
		}
		return reply.Result
	}
	request(1, "initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"wire-check","version":"1"}}`)
	if _, err = io.WriteString(pipe, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ name, args, status string }{
		{"firemon_predefined-service", `{"vendor":"hillstone"}`, "ok"},
		{"firemon_search", `{"unexpected":"PRIVATE_VALUE"}`, "invalid"},
		{"firemon_change_apply", `{}`, "requires_operator"},
		{"fabric_settings_show", `{}`, "ok"},
		{"fabric_locate", `{"unexpected":true}`, "invalid"},
		{"fabric_change_apply", fmt.Sprintf(`{"reference":%q}`, strings.Repeat("a", 64)), "requires_operator"},
		{"swtele_settings_show", `{}`, "ok"},
		{"swtele_locate", `{"unexpected":true}`, "invalid"},
		{"swtele_inventory_sync", `{}`, "requires_operator"},
		{"baseline_checks", `{"topics":true}`, "ok"},
		{"baseline_check", `{"unexpected":true}`, "invalid"},
		{"baseline_change_apply", fmt.Sprintf(`{"reference":%q}`, strings.Repeat("a", 64)), "requires_operator"},
		{"wireless_settings_show", `{}`, "ok"},
		{"wireless_find", `{"unexpected":true}`, "invalid"},
		{"wireless_change_apply", fmt.Sprintf(`{"reference":%q}`, strings.Repeat("a", 64)), "requires_operator"},
		{"netops_locate", `{"target":"192.0.2.71","environment":"lab"}`, "partial"},
		{"netops_locate", `{"target":"192.0.2.71","live":true}`, "invalid"},
		{"netops_collect", `{}`, "denied"},
		{"netops_change_apply", `{}`, "requires_operator"},
		{"netops_change_apply", fmt.Sprintf(`{"reference":%q}`, strings.Repeat("b", 64)), "requires_operator"},
		{"bam_config_check", `{}`, "ok"},
		{"bam_ip", `{"target":"192.0.2.71","live":true}`, "invalid"},
		{"bam_host_resume", `{"execution-id":"00112233445566778899aabbccddeeff","apply":true}`, "invalid"},
		{"netops_locate", `{}`, "invalid"},
		{"bam_deploy", `{"service":"dns"}`, "requires_operator"},
	} {
		reply := request(i+2, "tools/call", fmt.Sprintf(`{"name":%q,"arguments":%s}`, tc.name, tc.args))
		doc, ok := reply["structuredContent"].(map[string]any)
		if !ok || doc["status"] != tc.status {
			t.Fatalf("%s: %v", tc.name, doc)
		}
		unknownField := tc.name == "bam_ip" || tc.name == "bam_host_resume"
		if unknownField || tc.name == "netops_locate" && tc.args == "{}" {
			issues, _ := doc["issues"].([]any)
			if len(issues) != 1 {
				t.Fatalf("%s: expected one argument error, got %v", tc.name, issues)
			}
			issue, _ := issues[0].(map[string]any)
			if unknownField && (issue["reason"] != "unknown_field" || issue["field"] != nil) {
				t.Fatalf("unknown input was disclosed: %v", issue)
			}
			if tc.name == "netops_locate" && (issue["reason"] != "required" || issue["field"] != "target") {
				t.Fatalf("missing safe correction: %v", issue)
			}
			if issue["code"] != "invalid_arguments" || reply["isError"] != true {
				t.Fatalf("%s: unexpected error response %v", tc.name, reply)
			}
		}
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	if scanner.Scan() || scanner.Err() != nil {
		t.Fatalf("unexpected trailing stdout %q (%v)", scanner.Text(), scanner.Err())
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	log := diagnostics.String()
	if strings.Contains(log, "PRIVATE_VALUE") || strings.Contains(log, "192.0.2.") || strings.Contains(log, home) || strings.Contains(log, strings.Repeat("a", 64)) {
		t.Fatal("unsafe local diagnostics")
	}
	for line := range strings.SplitSeq(strings.TrimSpace(log), "\n") {
		var event struct{ Operation, Status string }
		if json.Unmarshal([]byte(line), &event) != nil || event.Operation == "" || event.Status == "" {
			t.Fatalf("expected safe JSON diagnostics: %.120s", line)
		}
	}
	if !strings.Contains(log, `"operation":"firemon.search"`) || !strings.Contains(log, `"status":"partial"`) {
		t.Fatal("missing stdio operation outcomes")
	}
}

func dialFixture(t *testing.T, grants string) (context.Context, *mcp.ClientSession, string) {
	t.Helper()
	return dialCatalog(t, grants, "full")
}
func dialCatalog(t *testing.T, grants, catalog string) (context.Context, *mcp.ClientSession, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	t.Cleanup(cancel)
	home := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestStdio$")
	child.Dir = home
	child.Env = []string{"GATEWORK_TEST_MCP_CHILD=1", "GATEWORK_TEST_MCP_CATALOG=" + catalog, "GATEWORK_TEST_MCP_GRANTS=" + grants, "HOME=" + home,
		"GATEWORK_CONFIG_HOME=" + filepath.Join(home, "conf"), "GATEWORK_DATA_HOME=" + filepath.Join(home, "data")}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	s, err := client.Connect(ctx, &mcp.CommandTransport{Command: child}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return ctx, s, home
}

func TestStdioWatchGrant(t *testing.T) {
	ctx, session, home := dialFixture(t, "collect")
	dir := filepath.Join(home, "conf", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"no-devices.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n- {id: ac-test, mgmt: 127.0.0.1, platform: h3c_wireless}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(name string, args map[string]any) map[string]any {
		t.Helper()
		r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		doc, ok := r.StructuredContent.(map[string]any)
		if !ok || r.IsError || doc["status"] != "ok" {
			t.Fatalf("%s: %v", name, doc)
		}
		return doc["result"].(map[string]any)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"wireless_watch", map[string]any{"environment": "no-devices", "select": []string{"id=ac-test"}, "interval": "30s", "rounds": 1}},
	} {
		ticket := invoke(tc.name, tc.args)
		id, ok := ticket["id"].(string)
		if !ok || len(id) != 32 {
			t.Fatalf("%s: invalid ticket %v", tc.name, ticket)
		}
		args := map[string]any{"id": id}
		invoke("netops_watch_cancel", args)
		status := invoke("netops_watch_status", args)
		if status["id"] != id || status["operation"] != strings.ReplaceAll(tc.name, "_", ".") {
			t.Fatalf("%s: unexpected status %v", tc.name, status)
		}
	}
}

// The public catalog is also the machine-readable capability boundary.
func checkToolContract(t *testing.T, item *mcp.Tool) {
	t.Helper()
	schema, ok := item.InputSchema.(map[string]any)
	if !ok || schema["additionalProperties"] != false {
		t.Fatalf("%s accepts undeclared input", item.Name)
	}
	properties, _ := schema["properties"].(map[string]any)
	for _, key := range []string{"args", "argv", "raw_args", "script", "commands", "password", "token", "api-key", "env-file", "config", "hosts", "ssh-port"} {
		if key == "script" && item.Name == "netops_change_plan_deploy" && item.Meta["gatework.dev/effect"] == "operator_cli" {
			field, _ := properties[key].(map[string]any)
			if field["x-gatework-cli-flag"] == "script" {
				continue // File path rendered into the human-operated CLI command.
			}
		}
		if _, ok := properties[key]; ok {
			t.Fatalf("%s exposes transport input %s", item.Name, key)
		}
	}
	switch item.Meta["gatework.dev/effect"] {
	case "collect", "watch", "plan", "verify", "verify+plan":
		if item.Meta["gatework.dev/allowed"] != false {
			t.Fatalf("%s granted by default", item.Name)
		}
	}
}

func TestStdioCollectInventoryBoundary(t *testing.T) {
	for _, catalog := range []string{"full", "compact"} {
		t.Run(catalog, func(t *testing.T) { checkStdioInventoryBoundary(t, catalog) })
	}
}
func checkStdioInventoryBoundary(t *testing.T, catalog string) {
	t.Helper()
	ctx, s, home := dialCatalog(t, "collect", catalog)
	conf := filepath.Join(home, "conf")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"netops.yml":  "environment: lab\nenvironments:\n  lab: {inventory: devices.yml}\n",
		"devices.yml": "devices:\n  - {id: leaf-a, mgmt: 192.0.2.11, platform: cisco_nxos}\n  - {id: leaf-b, mgmt: 192.0.2.12, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(filepath.Join(conf, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		name := "fabric_collect"
		if catalog == "compact" {
			name = "netops_operation_run"
			args = map[string]any{"operation": "fabric.collect", "arguments": args}
		}
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, input := range []map[string]any{
		{"all": true}, {}, {"select": []string{"192.0.2.253"}}, {"select": []string{"id=leaf-a", "id=leaf-b"}}, {"select": []string{"ip=0.0.0.0/0"}},
	} {
		input["environment"] = "lab"
		input["dry-run"] = true
		if r := call(input); !r.IsError {
			t.Fatalf("admitted missing or fleet targets for %v: %v", input, r.StructuredContent)
		}
	}
	r := call(map[string]any{"environment": "lab", "dry-run": true, "select": []string{"id=leaf-a"}})
	doc := r.StructuredContent.(map[string]any)
	payload, ok := doc["result"].(map[string]any)
	if r.IsError || !ok || doc["status"] != "ok" {
		t.Fatalf("scoped dry run: %v", doc)
	}
	targets := payload["targets"].([]any)
	if len(targets) != 1 || targets[0].(map[string]any)["id"] != "leaf-a" {
		t.Fatalf("selected wrong inventory members: %v", targets)
	}
	for _, key := range []string{"hosts", "args", "script", "password"} {
		r := call(map[string]any{"environment": "lab", "dry-run": true, key: "private-fixture"})
		text := r.Content[0].(*mcp.TextContent).Text
		if !r.IsError || !strings.Contains(text, "invalid_arguments") || strings.Contains(text, "private-fixture") {
			t.Fatalf("invalid %s reached the provider or echoed the value", key)
		}
	}
}

func TestStdioStartupDiagnosticsRedactInputs(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	for _, tc := range []struct {
		level string
		args  []string
	}{
		{"PRIVATE_LEVEL", nil},
		{"off", []string{"--PRIVATE_FLAG"}},
		{"info", []string{"--allow", "PRIVATE_GRANT"}},
		{"", []string{"--catalog", "netdisco", "--netdisco-config", filepath.Join(t.TempDir(), "PRIVATE_FILE")}},
	} {
		t.Setenv("GATEWORK_LOG_LEVEL", tc.level)
		var out bytes.Buffer
		err := run(t.Context(), tc.args, &out)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 {
			t.Fatalf("unsafe diagnostic or stdout: %v %q", err, out.String())
		}
	}
}

func expectedFailure(t *testing.T, doc map[string]any) string {
	t.Helper()
	items, _ := doc["issues"].([]any)
	if len(items) == 0 {
		t.Fatal("missing error diagnostic")
	}
	issue, _ := items[0].(map[string]any)
	switch issue["code"] {
	case "permission_denied", "access_denied":
		return "denied"
	case "invalid_arguments", "invalid_config":
		return "invalid"
	case "cancelled", "interrupted":
		return "interrupted"
	default:
		return "failed"
	}
}
