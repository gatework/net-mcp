package main

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/observe"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/bootstrap"
)

const observePolicy = `environment: lab
actors:
  collector: [{role: admin, modules: [netdisco, zabbix, assurance], permissions: [read, online_read, collect], scope: ["site=west"]}]
  east: [{role: viewer, modules: [netdisco, zabbix, assurance], scope: ["site=east"]}]
  joint: [{role: viewer, modules: [netdisco, zabbix, assurance], scope: ["site=west"]}]
  without_zabbix: [{role: viewer, modules: [netdisco, assurance]}]
  without_netdisco: [{role: viewer, modules: [zabbix, assurance]}]
  without_assurance: [{role: viewer, modules: [zabbix, netdisco]}]
  split:
    - {role: viewer, modules: [assurance, netdisco], scope: ["site=west"]}
    - {role: viewer, modules: [zabbix], scope: ["site=east"]}
`

const observeBindings = `version: 1
environment: lab
bindings:
  - device_id: sw1
    port: Gi1/0/1
    netdisco: {address: 192.0.2.10, port: Gi1/0/1}
    zabbix: {host_id: "101", if_index: 10101, items: {inbound_bps: "1001"}}
  - device_id: sw2
    port: Gi1/0/2
    netdisco: {address: 192.0.2.11, port: Gi1/0/2}
    zabbix: {host_id: "102", if_index: 10102, items: {inbound_bps: "1002"}}
`

func observeServer(t *testing.T, upstream, allow string) (string, *security.Store) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(dir, "data"))
	inventory := ndFile(t, filepath.Join(dir, "devices.yml"), ndInventory)
	cfg := observe.Config{
		Version:  1,
		Policy:   ndFile(t, filepath.Join(dir, "policy.yml"), observePolicy),
		Netdisco: ndFile(t, filepath.Join(dir, "nd.yml"), "environment: lab\nurl: "+upstream+"\nread_token: integration-reader-token\n"),
		Zabbix:   ndFile(t, filepath.Join(dir, "z.yml"), "environment: lab\nurl: "+upstream+"/api_jsonrpc.php\nversion: '8.0'\nread_token: integration-zabbix-token\n"),
		Bindings: ndFile(t, filepath.Join(dir, "bindings.yml"), observeBindings),
	}
	rt, err := observe.Managed(t.Context(), cfg, "lab", inventory, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	store, err := security.Open(t.Context(), filepath.Join(dir, "private", "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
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
	opts := serveOptions{policy: cfg.Policy, netdiscoConfig: cfg.Netdisco, runtime: rt, config: cfg}
	modules, err := opts.catalogs("test", "lab", dir, &bootstrap.Environment{Inventory: inventory}, ceiling, store, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	srv.Config.Handler, err = managedHTTP(modules, store, cfg.Policy, "lab", srv.Listener.Addr(), "", logger)
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	return srv.URL, store
}

func checkAssuranceDirectory(t *testing.T, s *mcp.ClientSession, visible bool) {
	t.Helper()
	if names := sessionNames(t, s); slices.Contains(names, "assurance_port_observe") != visible {
		t.Fatalf("assurance visibility = %t, tools %v", visible, names)
	}
	const op = "assurance.binding.candidates"
	reply, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "netops_operation_search", Arguments: ndArgs{"query": op}})
	if err != nil || reply.IsError {
		t.Fatalf("search %s: %v %v", op, reply, err)
	}
	matches := reply.StructuredContent.(ndArgs)["matches"].([]any)
	if visible && (len(matches) != 1 || matches[0].(ndArgs)["operation"] != op) || !visible && len(matches) != 0 {
		t.Fatalf("expected %s visibility %t, got %v", op, visible, matches)
	}
}

func checkObservationSearch(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	for _, tc := range []struct{ query, want string }{
		{"Zabbix 上有哪些未恢复告警", "zabbix.problem.list"},
		{"联合诊断交换机端口状态是否一致", "assurance.port.observe"},
		{"如何核验端口绑定的 ifIndex", "assurance.binding.check"},
	} {
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "netops_operation_search", Arguments: ndArgs{"query": tc.query}})
		if err != nil || res.IsError {
			t.Fatalf("search %q: %v %v", tc.query, res, err)
		}
		matches := res.StructuredContent.(ndArgs)["matches"].([]any)
		if len(matches) == 0 {
			t.Errorf("search %q returned no matches", tc.query)
		} else if first := matches[0].(ndArgs)["operation"]; first != tc.want {
			t.Errorf("search %q returned %s first, want %s", tc.query, first, tc.want)
		}
	}
}

func TestObserveHTTP(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		var rpc struct {
			ID     int
			Method string
			Params struct{ HostIDs []string }
		}
		if req.Method != http.MethodPost || req.URL.Path != "/api_jsonrpc.php" || req.Header.Get("Authorization") != "Bearer integration-zabbix-token" ||
			json.NewDecoder(req.Body).Decode(&rpc) != nil || !slices.Equal(rpc.Params.HostIDs, []string{"101"}) {
			t.Errorf("unexpected upstream request %s %s %v", req.Method, req.URL.Path, rpc)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		var result []ndArgs
		switch rpc.Method {
		case "host.get":
			result = []ndArgs{{"hostid": "101", "host": "west-router", "name": "west", "status": "0", "maintenance_status": "0"}}
		case "item.get":
			result = []ndArgs{{"hostid": "101", "itemid": "1001", "name": "input", "key_": "net.if.in[ifInOctets.10101]", "units": "bps", "value_type": "3", "status": "0", "state": "0"}}
		default:
			t.Errorf("unexpected method %s", rpc.Method)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(ndArgs{"jsonrpc": "2.0", "id": rpc.ID, "result": result}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(up.Close)
	base, store := observeServer(t, up.URL, "")
	token := func(t *testing.T, actor string, limits security.Limits) string {
		t.Helper()
		_, secret, err := store.Issue(t.Context(), "fixture", actor, limits, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	west := ndArgs{"device": "sw1", "port": "Gi1/0/1"}
	east := ndArgs{"device": "sw2", "port": "Gi1/0/2"}
	secret := token(t, "joint", security.Limits{})
	zabbix := testSession(t, base+"/mcp/zabbix", secret)
	if names := sessionNames(t, zabbix); !slices.Contains(names, "zabbix_host_get") || slices.Contains(names, "assurance_port_observe") || slices.Contains(names, "zabbix_refresh") {
		t.Fatal(names)
	}
	assurance := testSession(t, base+"/mcp/assurance", secret)
	if names := sessionNames(t, assurance); !slices.Contains(names, "assurance_binding_candidates") || slices.Contains(names, "zabbix_host_get") || slices.Contains(names, "assurance_refresh") {
		t.Fatal(names)
	}
	unified := testSession(t, base+"/mcp", secret)
	checkAssuranceDirectory(t, unified, true)
	checkObservationSearch(t, unified)
	host := ndArgs{"host_id": "101"}
	for _, doc := range []ndArgs{
		ndCall(t, zabbix, "zabbix_host_get", host, "ok"),
		ndCall(t, unified, "netops_operation_run", ndArgs{"operation": "zabbix.host.get", "arguments": host}, "ok"),
	} {
		if h := doc["result"].(ndArgs); h["host_id"] != "101" || h["collecting"] != true {
			t.Fatal(h)
		}
	}
	candidates := ndCall(t, assurance, "assurance_binding_candidates", west, "ok")["result"].(ndArgs)["results"].([]any)
	if len(candidates) != 1 || candidates[0].(ndArgs)["item_id"] != "1001" || candidates[0].(ndArgs)["role"] != "inbound_bps" {
		t.Fatal(candidates)
	}
	if hits.Load() != 3 {
		t.Fatalf("upstream calls = %d, want 3", hits.Load())
	}
	ndCall(t, zabbix, "zabbix_host_get", ndArgs{"host_id": "102"}, "error")
	ndCall(t, assurance, "assurance_port_observe", east, "error")
	for _, tc := range []struct {
		actor  string
		limits security.Limits
	}{
		{"without_zabbix", security.Limits{}},
		{"without_netdisco", security.Limits{}},
		{"without_assurance", security.Limits{}},
		{"joint", security.Limits{Modules: []string{"zabbix", "assurance"}}},
	} {
		t.Run(tc.actor, func(t *testing.T) {
			restricted := token(t, tc.actor, tc.limits)
			serveStatus(t, base+"/mcp/assurance", restricted, "", http.StatusForbidden)
			if tc.actor == "without_zabbix" {
				serveStatus(t, base+"/mcp/zabbix", restricted, "", http.StatusForbidden)
			}
			s := testSession(t, base+"/mcp", restricted)
			checkAssuranceDirectory(t, s, false)
			ndCall(t, s, "netops_operation_run", ndArgs{"operation": "assurance.binding.candidates", "arguments": west}, "error")
		})
	}
	// All three grants exist, but no device satisfies their combined filters.
	for _, restricted := range []string{token(t, "split", security.Limits{}), token(t, "joint", security.Limits{Scope: []string{"site=east"}})} {
		for _, path := range []string{"/mcp/assurance", "/mcp"} {
			s := testSession(t, base+path, restricted)
			for _, args := range []ndArgs{west, east} {
				doc := ndCall(t, s, "assurance_port_observe", args, "error")
				if issues := doc["issues"].([]any); len(issues) != 1 || issues[0].(ndArgs)["code"] != "permission_denied" {
					t.Fatalf("unexpected scope denial: %v", issues)
				}
			}
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("denied observations reached upstream: %d extra calls", hits.Load()-3)
	}
	checkAssuranceDirectory(t, unified, true)
}

func TestObserveHTTPEvidence(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		if req.Method != http.MethodGet {
			// Zabbix is unavailable. Persist only the visible Netdisco evidence.
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(ndArgs{
			"ip": "192.0.2.10", "port": "Gi1/0/1", "up": "up", "ifindex": 10101,
			"last_discover": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		})
	}))
	t.Cleanup(up.Close)
	base, store := observeServer(t, up.URL, "collect")
	session := func(actor string) *mcp.ClientSession {
		t.Helper()
		_, secret, err := store.Issue(t.Context(), "test", actor, security.Limits{}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return testSession(t, base+"/mcp/assurance", secret)
	}
	collector := session("collector")
	viewer := session("joint")
	if !slices.Contains(sessionNames(t, collector), "assurance_refresh") || slices.Contains(sessionNames(t, viewer), "assurance_refresh") {
		t.Fatal("refresh availability must respect the caller's collect grant")
	}
	doc := ndCall(t, collector, "assurance_refresh", ndArgs{"device": "sw1", "port": "Gi1/0/1"}, "partial")
	id, ok := doc["result"].(ndArgs)["collection_id"].(string)
	if !ok || id == "" || hits.Load() == 0 {
		t.Fatal("missing online evidence")
	}
	count := hits.Load()
	links, _ := doc["next_actions"].([]any)
	if len(links) != 1 || links[0].(ndArgs)["operation"] != "assurance.model" {
		t.Fatalf("expected a single replay action, got %v", links)
	}
	ref := links[0].(ndArgs)["arguments"].(ndArgs)
	if len(ref) != 1 || ref["collection_id"] != id {
		t.Fatal("follow-up must pin the just saved evidence")
	}
	history := ndCall(t, viewer, "assurance_model", ref, "partial")
	if history["evidence"].([]any)[0].(ndArgs)["mode"] != "historical" || history["result"].(ndArgs)["collection_id"] != id {
		t.Fatal("wrong historical collection")
	}
	east := session("east")
	ndCall(t, east, "assurance_model", ref, "error")
	page := ndCall(t, east, "assurance_collections", ndArgs{}, "ok")["result"].(ndArgs)
	if len(page["results"].([]any)) != 0 || hits.Load() != count {
		t.Fatal("history must be scoped and offline")
	}
}
