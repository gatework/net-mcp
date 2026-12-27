package observe

import (
	"encoding/json"
	"errors"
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
	"time"

	"github.com/gatework/netops/v2/operator"
)

const testInventory = "devices:\n  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}\n"
const testBindings = `version: 1
environment: lab
bindings:
  - device_id: sw1
    port: Ethernet1/1
    netdisco: {address: 192.0.2.10, port: Eth1/1}
    zabbix: {host_id: "101", if_index: 8, items: {oper_status: "201"}}
`

type lab struct {
	calls atomic.Int32
	mode  atomic.Value
}

func (l *lab) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	l.calls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	mode, _ := l.mode.Load().(string)
	if mode == "offline" {
		http.Error(w, "secret", http.StatusServiceUnavailable)
		return
	}
	if req.Method == http.MethodGet {
		if req.URL.Query().Get("q") == "02:00:00:00:00:01" {
			_, _ = fmt.Fprintf(w, `{"sightings":[{"mac":"02:00:00:00:00:01","switch":"192.0.2.10","port":"Eth1/1","vlan":"100","active":true,"port_is_uplink":false,"time_last":%q}]}`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339))
			return
		}
		const device = "/api/v1/object/device/192.0.2.10"
		switch req.URL.Path {
		case device:
			_, _ = fmt.Fprintf(w, `{"ip":"192.0.2.10","last_discover":%q}`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339))
		case device + "/port/Eth1/1":
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10","port":"Eth1/1","up":"up","up_admin":"up","custom_fields":{"key":"secret"}}`)
		case device + "/port/Eth1/1/properties":
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10","port":"Eth1/1","ifindex":8}`)
		default:
			http.NotFound(w, req)
		}
		return
	}
	var rpc struct {
		ID     int
		Method string
	}
	if json.NewDecoder(req.Body).Decode(&rpc) != nil || mode == "unavailable" {
		http.Error(w, "secret", http.StatusServiceUnavailable)
		return
	}
	result := "[]"
	switch rpc.Method {
	case "hostinterface.get":
		result = `[{"hostid":"101","interfaceid":"301","type":"2","ip":"192.0.2.10","useip":"1","available":"1"}]`
	case "host.get":
		result = `[{"hostid":"101","name":"leaf","host":"leaf","status":"0","maintenance_status":"0"}]`
	case "item.get":
		key := "net.if.status[ifOperStatus.8]"
		if mode == "wrong_index" {
			key = "net.if.status[ifOperStatus.9]"
		}
		value := "1"
		if mode == "down" {
			value = "2"
		}
		result = fmt.Sprintf(`[{"hostid":"101","itemid":"201","key_":%q,"status":"0","state":"0","value_type":"3","lastclock":"%d","lastvalue":%q}]`, key, time.Now().Unix()-10, value)
	case "trigger.get":
		result = `[{"triggerid":"401","priority":"5","status":"0","state":"0","value":"0","items":[{"hostid":"101","itemid":"201"}]}]`
	case "problem.get", "event.get":
	default:
		http.Error(w, "unexpected", http.StatusBadRequest)
		return
	}
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, rpc.ID, result)
}

func put(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func setup(t *testing.T) (*lab, *Runtime, Config) {
	t.Helper()
	l := new(lab)
	server := httptest.NewServer(l)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(dir, "data"))
	t.Setenv("GATEWORK_CONFIG_HOME", dir)
	t.Setenv("NET_MCP_CONFIG", "")
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	inv := put(t, filepath.Join(dir, "devices.yml"), testInventory)
	base := "environment: lab\nscope: ['site=west']\ninventory: " + inv + "\nread_token: dummy-secret\nurl: " + server.URL
	put(t, filepath.Join(dir, "nd.yml"), base+"\n")
	put(t, filepath.Join(dir, "z.yml"), base+"/api_jsonrpc.php\nversion: '7.4'\n")
	put(t, filepath.Join(dir, "bindings.yml"), testBindings)
	put(t, filepath.Join(dir, "net-mcp.yml"), "version: 1\nnetdisco: nd.yml\nzabbix: z.yml\nbindings: bindings.yml\n")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Personal(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return l, r, cfg
}

func invoke(t *testing.T, reg *operator.Registry, id, status string, args object) object {
	t.Helper()
	doc, err := reg.Call(t.Context(), id, args, operator.Grants{"collect": true})
	if err != nil || doc["status"] != status {
		t.Fatalf("%s: want %s, got %#v %v", id, status, doc, err)
	}
	data, err := json.Marshal(doc)
	if err != nil || strings.Contains(string(data), "secret") {
		t.Fatal("unsafe public response")
	}
	return doc
}

func TestJointDiagnosis(t *testing.T) {
	l, r, _ := setup(t)
	for _, module := range []string{"assurance", "netdisco", "zabbix"} {
		if _, err := operator.NewRegistry(r.Operations(module)); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := operator.NewRegistry(r.Operations("assurance"))
	if err != nil {
		t.Fatal(err)
	}
	args := object{"device": "sw1", "port": "Ethernet1/1"}
	for _, tc := range []struct{ mode, status, state string }{
		{"up", "ok", "observed_up"}, {"down", "needs_review", "conflicting_states"}, {"unavailable", "partial", "insufficient_evidence"}, {"wrong_index", "failed", ""},
	} {
		l.mode.Store(tc.mode)
		doc := invoke(t, reg, "assurance.port.observe", tc.status, args)
		if tc.state != "" && doc["result"].(Snapshot).Assessment != tc.state {
			t.Fatal(doc)
		}
	}
	l.mode.Store("up")
	endpoint := invoke(t, reg, "assurance.endpoint.locate", "ok", object{"mac": "02:00:00:00:00:01"})["result"].(location)
	if endpoint.Observation == nil || endpoint.Observation.Assessment != "observed_up" {
		t.Fatal(endpoint)
	}
	if _, err := os.Stat(r.root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ordinary read created evidence")
	}
}

func TestExplicitEvidence(t *testing.T) {
	l, r, c := setup(t)
	reg, err := operator.NewRegistry(r.Operations("assurance"))
	if err != nil {
		t.Fatal(err)
	}
	args := object{"device": "sw1", "port": "Ethernet1/1"}
	refresh := func() string {
		return invoke(t, reg, "assurance.refresh", "partial", args)["result"].(Snapshot).Collection
	}
	first := refresh()
	l.mode.Store("down")
	second := refresh()
	if first == second || first == "" {
		t.Fatal("missing immutable ID")
	}
	l.mode.Store("offline")
	before := l.calls.Load()
	reopened, err := Personal(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reg, err = operator.NewRegistry(reopened.Operations("assurance"))
	if err != nil {
		t.Fatal(err)
	}
	page := invoke(t, reg, "assurance.collections", "ok", nil)["result"].(batchPage)
	if len(page.Results) != 2 {
		t.Fatal(page)
	}
	saved := object{"collection_id": first}
	doc := invoke(t, reg, "assurance.model", "partial", saved)
	if doc["result"].(Snapshot).Collection != first || !slices.Contains(doc["result"].(Snapshot).Issues, "inbound_bps_unbound") {
		t.Fatal(doc)
	}
	diff := invoke(t, reg, "assurance.compare", "partial", object{"collection_id": first, "other_id": second})["result"].(comparison)
	if !diff.AssessmentChanged || diff.Current != "conflicting_states" {
		t.Fatal(diff)
	}
	put(t, r.path, strings.ReplaceAll(testInventory, "west", "east"))
	if _, err := reg.Call(t.Context(), "assurance.model", saved, nil); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("scope: %v", err)
	}
	if l.calls.Load() != before {
		t.Fatal("offline read attempted an upstream query")
	}
}

func TestInvalidConfigAndArguments(t *testing.T) {
	l, r, c := setup(t)
	reg, err := operator.NewRegistry(r.Operations("zabbix"))
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []object{{"host_id": "109", "item_id": "201"}, {"host_id": "101", "item_id": "201", "since": "1h", "from": 1}, {"host_id": "101", "item_id": "201", "since": "7441h"}} {
		if _, err := reg.Call(t.Context(), "zabbix.traffic", args, operator.Grants{"collect": true}); err == nil {
			t.Fatal(args)
		}
	}
	if l.calls.Load() != 0 {
		t.Fatal("invalid input reached provider")
	}
	for _, bad := range []string{testBindings + "---\n{}\n", testBindings + "unknown: secret\n", strings.ReplaceAll(testBindings, "192.0.2.10", "192.0.2.11"), testBindings + strings.Split(testBindings, "bindings:\n")[1]} {
		put(t, c.Bindings, bad)
		if c.Validate(t.Context()) == nil {
			t.Fatal("accepted invalid bindings")
		}
	}
}

func TestBoundQueries(t *testing.T) {
	_, r, _ := setup(t)
	reg, err := operator.NewRegistry(r.Operations("zabbix"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"interface.list", "event.list", "problem.list", "host.get"} {
		invoke(t, reg, "zabbix."+name, "ok", object{"host_id": "101"})
	}
	invoke(t, reg, "zabbix.host.search", "ok", object{"query": "leaf"})
	item := invoke(t, reg, "zabbix.item.get", "ok", object{"host_id": "101", "item_id": "201"})["result"].(sample)
	if item.Status != "current" || item.Value == nil || *item.Value != "1" {
		t.Fatal(item)
	}
	refresh := invoke(t, reg, "zabbix.refresh", "partial", object{"device": "sw1", "port": "Ethernet1/1"})["result"].(Snapshot)
	if refresh.Netdisco != nil || refresh.Zabbix == nil {
		t.Fatal(refresh)
	}
	if _, err := reg.Call(t.Context(), "zabbix.model", object{"collection_id": refresh.Collection}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSampleClassification(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "NaN", "+Inf", "-1", "0x1p3", "1_000", "1e-999"} {
		if validValue("inbound_bps", bad) {
			t.Errorf("bad sample accepted %q", bad)
		}
	}
	for _, good := range []string{"0", "0.0", "1.3e5", "0e-7"} {
		if !validValue("inbound_bps", good) {
			t.Errorf("valid sample rejected %q", good)
		}
	}
}

func TestEvidenceScopeAndBinding(t *testing.T) {
	l, r, c := setup(t)
	reg, err := operator.NewRegistry(r.Operations("netdisco"))
	if err != nil {
		t.Fatal(err)
	}
	saved := invoke(t, reg, "netdisco.refresh", "ok", object{"device": "sw1", "port": "Ethernet1/1"})["result"].(Snapshot)
	if saved.Zabbix != nil || saved.Netdisco == nil {
		t.Fatal(saved)
	}
	before := l.calls.Load()
	put(t, c.Bindings, strings.ReplaceAll(testBindings, "Eth1/1", "Eth1/2"))
	other, err := Personal(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, module := range []string{"netdisco", "zabbix", "assurance"} {
		catalog, err := operator.NewRegistry(other.Operations(module))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := catalog.Call(t.Context(), module+".model", object{"collection_id": saved.Collection}, nil); !errors.Is(err, operator.ErrDenied) {
			t.Fatal(module, err)
		}
	}
	if l.calls.Load() != before {
		t.Fatal("unexpected network access during replay")
	}
}
