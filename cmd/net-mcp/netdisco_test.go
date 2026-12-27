package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
)

const ndInventory = "devices:\n  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}\n  - {id: sw2, mgmt: 192.0.2.11, site: east, platform: cisco_nxos}\n"
const ndPolicy = `environment: lab
actors:
  noc: [{role: viewer, modules: [netdisco], scope: ["site=west"]}]
  admin: [{role: admin, modules: [netdisco], permissions: [online_read, sensitive_read, discover]}]
  regular: [{role: admin, modules: [netdisco]}]
`
const ndDiscovery = "discovery: {token: integration-admin-token, username: integration-admin, single_device_verified: true}\n"

type ndFixture struct {
	base, path, inventory, policy string
	store                         *security.Store
	issuer                        server.TokenIssuer
}

func ndFile(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func ndServer(t *testing.T, upstream, extra string) *ndFixture {
	t.Helper()
	return ndConfigured(t, upstream, extra, ndPolicy, "sensitive_read,discover")
}

func ndConfigured(t *testing.T, upstream, extra, policy, allow string) *ndFixture {
	t.Helper()
	dir := t.TempDir()
	f := &ndFixture{
		policy:    ndFile(t, filepath.Join(dir, "access.yml"), policy),
		inventory: ndFile(t, filepath.Join(dir, "devices.yml"), ndInventory),
		path:      ndFile(t, filepath.Join(dir, "netdisco.yml"), "environment: lab\nurl: "+upstream+"\nread_token: integration-reader-token\n"+extra),
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "private", "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	ceiling, err := parseCeiling(allow)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	opts := serveOptions{policy: f.policy, netdiscoConfig: f.path}
	nd, err := opts.netdiscoCatalog("test", f.inventory, ceiling, store, logger, server.NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	f.issuer = nd.IssueNetdiscoToken
	modules := map[string]*server.Managed{netdiscoEndpoint: nd}
	server.BindCatalogs(modules, "lab", nil)
	srv := httptest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	srv.Config.Handler, err = managedHTTP(modules, store, f.policy, "lab", srv.Listener.Addr(), "", logger)
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	f.base = srv.URL
	return f
}

func (f *ndFixture) session(t *testing.T, actor, path string, scope ...string) *mcp.ClientSession {
	t.Helper()
	_, secret, err := f.store.Issue(t.Context(), "fixture", actor, security.Limits{Modules: []string{"netdisco"}, Scope: scope}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return testSession(t, f.base+path, secret)
}

type ndArgs = map[string]any

func ndCall(t *testing.T, s *mcp.ClientSession, tool string, args ndArgs, want string) ndArgs {
	t.Helper()
	reply, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	doc, ok := reply.StructuredContent.(map[string]any)
	status := want
	switch want {
	case "pending", "approved", "running", "completed", "verified", "accepted", "unconfirmed":
		if doc["state"] != want {
			t.Fatalf("%s: expected state %s, got %v", tool, want, doc["state"])
		}
		status = "ok"
		if want == "unconfirmed" {
			status = "needs_review"
		}
	case "error":
		status = expectedFailure(t, doc)
	}
	if !ok || doc["status"] != status || doc["schema"] != "gatework.operation.v2" || reply.IsError != (want == "error" || want == "failed") {
		t.Fatalf("%s: expected %s, got %#v", tool, want, doc)
	}
	return doc
}

func ndPrepare(t *testing.T, s *mcp.ClientSession, key string) ndArgs {
	t.Helper()
	doc := ndCall(t, s, "netdisco_change_prepare", ndArgs{"device_id": "sw1", "request_id": key}, "pending")
	return ndArgs{"change_id": doc["result"].(ndArgs)["change_id"]}
}

func (f *ndFixture) approve(t *testing.T, change ndArgs, ttl time.Duration) {
	t.Helper()
	id := change["change_id"].(string)
	c, err := f.store.Change(t.Context(), id)
	if err != nil || !strings.Contains(c.Plan.Review, "192.0.2.10") || strings.Contains(c.Plan.Review, "token") {
		t.Fatalf("plan: %+v, %v", c.Plan, err)
	}
	if err := f.store.Approve(t.Context(), id, "admin", "1001", c.Plan.Digest, ttl); err != nil {
		t.Fatal(err)
	}
}

func TestNetdiscoHTTP(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer integration-reader-token" || r.Method != http.MethodGet {
			t.Error("wrong upstream credential or method")
		}
		switch r.URL.Path {
		case "/api/v1/search/device":
			_, _ = io.WriteString(w, `[{"ip":"192.0.2.11"},{"ip":"192.0.2.10","name":"west","log":"private"},{"ip":"192.0.2.12"}]`)
		case "/api/v1/object/device/192.0.2.10/port/Gi1/0/1/active_nodes_with_age":
			_, _ = io.WriteString(w, `[{"mac":"02:00:00:00:00:01","switch":"192.0.2.10","port":"Gi1/0/1","vlan":"100"}]`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer up.Close()
	f := ndServer(t, up.URL, ndDiscovery)
	viewer := f.session(t, "noc", netdiscoEndpoint)
	admin := f.session(t, "admin", netdiscoEndpoint)
	regular := f.session(t, "regular", netdiscoEndpoint)
	if len(sessionNames(t, viewer)) != 46 || len(sessionNames(t, admin)) != 73 || len(sessionNames(t, regular)) != 70 {
		t.Fatal("incorrect role projection", sessionNames(t, viewer), sessionNames(t, admin), sessionNames(t, regular))
	}
	for _, args := range []ndArgs{{"device": "192.0.2.11"}, {"device": "192.0.2.12"}, {"device": "192.0.2.10", "tenant": "lab"}} {
		ndCall(t, viewer, "netdisco_device_get", args, "error")
	}
	for _, args := range []ndArgs{{"q": "sw", "vendor": "Acme"}, {"ip": "192.0.2.10", "vendor": "Acme", "matchall": false}} {
		ndCall(t, viewer, "netdisco_device_search", args, "error")
	}
	ndCall(t, f.session(t, "admin", netdiscoEndpoint, "site=east"), "netdisco_change_prepare", ndArgs{"device_id": "sw1", "request_id": "foo"}, "error")
	if hits.Load() != 0 {
		t.Fatal("forbidden target reached the server")
	}
	for _, tc := range []struct {
		s     *mcp.ClientSession
		count float64
	}{{viewer, 1}, {admin, 3}, {f.session(t, "admin", netdiscoEndpoint, "site=east"), 1}} {
		got := ndCall(t, tc.s, "netdisco_device_search", ndArgs{"name": "sw"}, "ok")
		b, _ := json.Marshal(got)
		if got["result"].(ndArgs)["count"] != tc.count || strings.Contains(string(b), "private") {
			t.Fatalf("wrong scope: %s", b)
		}
	}
	ndCall(t, admin, "netdisco_port_nodes", ndArgs{"device": "192.0.2.10", "port": "Gi1/0/1"}, "ok")
	unified := f.session(t, "noc", "/mcp")
	hitsBefore := hits.Load()
	ndCall(t, unified, "netops_operation_run", ndArgs{"operation": "netdisco.port.nodes", "arguments": ndArgs{}}, "error")
	if hits.Load() != hitsBefore {
		t.Fatal("hidden operation invoked")
	}
	got := ndCall(t, unified, "netops_operation_run", ndArgs{"operation": "netdisco.device.search", "arguments": ndArgs{"vendor": "Acme"}}, "ok")
	if got["result"].(ndArgs)["count"] != float64(1) {
		t.Fatal(got)
	}
	ndFile(t, f.policy, strings.ReplaceAll(ndPolicy, "site=west", "site=east"))
	changed := ndCall(t, viewer, "netdisco_device_search", ndArgs{"name": "sw"}, "ok")
	if !strings.Contains(fmt.Sprint(changed), "192.0.2.11") {
		t.Fatal(changed)
	}
}

func TestNetdiscoStdio(t *testing.T) {
	if path := os.Getenv("GATEWORK_TEST_NETDISCO_CHILD"); path != "" {
		if err := run(context.Background(), []string{"--catalog", "netdisco", "--netdisco-config", path}, os.Stdout); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/object/device/192.0.2.10" {
			t.Errorf("unexpected call: %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"ip":"192.0.2.10","name":"sw1"}`)
	}))
	defer up.Close()
	home := t.TempDir()
	inv := ndFile(t, filepath.Join(home, "devices.yml"), ndInventory)
	cfg := ndFile(t, filepath.Join(home, "local.yml"), "environment: personal\nurl: "+up.URL+"\nread_token: local-reader\ninventory: "+inv+"\nscope: ['site=west']\n")
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	t.Cleanup(cancel)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestNetdiscoStdio$")
	child.Dir = home
	child.Env = []string{"GATEWORK_TEST_NETDISCO_CHILD=" + cfg, "HOME=" + home, "GATEWORK_DATA_HOME=" + filepath.Join(home, "data")}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: child}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	names := sessionNames(t, session)
	if len(names) != 46 || !slices.Contains(names, "netdisco_device_neighbors") || slices.Contains(names, "netdisco_statistics") || slices.Contains(names, "netdisco_port_nodes") || slices.Contains(names, "netdisco_change_prepare") {
		t.Fatal(names)
	}
	ndCall(t, session, "netdisco_device_get", ndArgs{"device": "192.0.2.10"}, "ok")
	denied := ndCall(t, session, "netdisco_device_get", ndArgs{"device": "192.0.2.11"}, "error")
	issues := denied["issues"].([]any)
	if len(issues) != 1 || issues[0].(ndArgs)["code"] != "permission_denied" {
		t.Fatalf("unexpected scope denial: %v", issues)
	}
	ndCall(t, session, "netdisco_device_get", ndArgs{"device": "not-an-ip"}, "error")
	ndCall(t, session, "netdisco_device_search", ndArgs{"q": "sw", "vendor": "Acme"}, "error")
}

func TestNetdiscoUnifiedSearch(t *testing.T) {
	f := ndServer(t, "https://netdisco.invalid", ndDiscovery)
	viewer := f.session(t, "noc", "/mcp")
	admin := f.session(t, "admin", "/mcp")
	for _, tc := range []struct {
		s           *mcp.ClientSession
		query, want string
	}{
		{viewer, "Netdisco 按 IP 定位终端接在哪台交换机", "netdisco.node.locate"},
		{viewer, "在 Netdisco 查看交换机端口的 VLAN 成员与速率", "netdisco.port.get"},
		{viewer, "Netdisco 双工不匹配和 STP 阻塞", "netdisco.port.issues"},
		{viewer, "netdisco.port.nodes", ""},
		{viewer, "netdisco.change.execute", ""},
		{admin, "Netdisco 准备重新发现单台设备", "netdisco.change.prepare"},
		{admin, "Netdisco 列出端口全部活跃终端 MAC", "netdisco.port.nodes"},
	} {
		res, err := tc.s.CallTool(t.Context(), &mcp.CallToolParams{Name: "netops_operation_search", Arguments: ndArgs{"query": tc.query}})
		if err != nil || res.IsError {
			t.Fatalf("search %q: %v %v", tc.query, res, err)
		}
		hits := res.StructuredContent.(ndArgs)["matches"].([]any)
		var got string
		if len(hits) > 0 {
			got = hits[0].(ndArgs)["operation"].(string)
		}
		if got != tc.want {
			t.Errorf("%q: got %q want %q", tc.query, got, tc.want)
		}
	}
}
