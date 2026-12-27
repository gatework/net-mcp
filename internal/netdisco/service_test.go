package netdisco_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

const (
	inventory = "devices:\n  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}\n  - {id: sw2, mgmt: 192.0.2.99, site: west, platform: cisco_nxos}\n"
	config    = "environment: lab\nurl: https://netdisco.invalid\nread_token: fixture-reader\n"
)

type args = map[string]any

func registry(t *testing.T, h http.HandlerFunc) (*operator.Registry, context.Context) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "devices.yml")
	if err := os.WriteFile(path, []byte(inventory), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := netdisco.NewManaged([]byte(strings.ReplaceAll(config, "https://netdisco.invalid", srv.URL)), "lab", path, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := operator.NewRegistry(s.Operations())
	if err != nil {
		t.Fatal(err)
	}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
		return module == "netdisco" && d.Site == "west"
	})
	return r, ctx
}

func call(ctx context.Context, t *testing.T, r *operator.Registry, name string, in args) string {
	t.Helper()
	doc, err := r.Call(ctx, "netdisco."+name, in, operator.Grants{"collect": true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(doc)
	if err != nil || len(b) > 64<<10 {
		t.Fatalf("response size=%d err=%v", len(b), err)
	}
	return string(b)
}

func TestNodeScopeAndPrivacy(t *testing.T) {
	var requests atomic.Int32
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		q := req.URL.Query()
		if req.URL.Path != "/api/v1/search/node" || q.Get("partial") != "false" || q.Get("archived") != "false" {
			t.Errorf("not an exact lookup: %v", req.URL)
		}
		switch q.Get("q") {
		case "198.51.100.1":
			_, _ = io.WriteString(w, `{"macs":[
				{"mac":"02:00:00:00:00:01","ip":"198.51.100.1","router_ip":"192.0.2.11","vrf":""},
				{"mac":"02:00:00:00:00:02","ip":"198.51.100.1","nbname":"private"},
				{"mac":"02:00:00:00:00:03","ip":"198.51.100.1","vrf":""},
				{"mac":"02:00:00:00:00:04","ip":"198.51.100.1","router_ip":"192.0.2.10","vrf":""},
				{"mac":"02:00:00:00:00:04","ip":"198.51.100.1","router_ip":"192.0.2.10","vrf":""},
				{"mac":"02:00:00:00:00:05","ip":"198.51.100.1","router_ip":"192.0.2.10","vrf":""}]}`)
		case "02:00:00:00:00:04", "02:00:00:00:00:05":
			_, _ = fmt.Fprintf(w, `{"sightings":[
			{"mac":%[1]q,"switch":"192.0.2.11","port":"private","vlan":"100"},
			{"mac":%[1]q,"switch":"192.0.2.10","port":"Gi1/0/1","vlan":"100","port_is_uplink":true,"port_remote_ip":"192.0.2.11"},
			{"mac":%[1]q,"switch":"192.0.2.10","port":"Gi1/0/2","vlan":"0100"}]}`, q.Get("q"))
		default:
			t.Errorf("followed unproven association: %v", q)
		}
	})
	doc := call(ctx, t, r, "node.locate", args{"ip": "198.51.100.1"})
	if requests.Load() != 3 || !strings.Contains(doc, `"count":4`) || !strings.Contains(doc, `"match":2`) || !strings.Contains(doc, `"uplink":true`) || !strings.Contains(doc, `"vlan":"0100"`) {
		t.Fatal(doc)
	}
	for _, value := range []string{"02:00:", "198.51.", "192.0.2.11", "private", "netdisco.port.get"} {
		if strings.Contains(doc, value) {
			t.Fatalf("leaked identifier or ambiguous suggestion %s: %s", value, doc)
		}
	}
}

func TestResultsAndLimits(t *testing.T) {
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/v1/search/device":
			row := `{"ip":"192.0.2.10","model":"` + strings.Repeat("x", 32768) + `"}`
			_, _ = io.WriteString(w, "["+row+","+strings.Replace(row, "192.0.2.10", "192.0.2.99", 1)+"]")
		case "/api/v1/search/node":
			_, _ = io.WriteString(w, strings.Repeat(" ", (8<<20)+1))
		case "/api/v1/object/device/192.0.2.10":
			_, _ = io.WriteString(w, `{"ip":"192.0.2.11","name":"private"}`)
		default:
			http.NotFound(w, req)
		}
	})
	for _, tc := range []struct {
		name string
		in   args
		want string
	}{
		{"device.search", args{"name": "sw", "limit": 1}, `"truncated_by":"count"`},
		{"device.search", args{"name": "sw"}, `"truncated_by":"bytes"`},
		{"node.locate", args{"mac": "02:00:00:00:00:01"}, "upstream_response_too_large"},
		{"port.get", args{"device": "192.0.2.10", "port": "unknown"}, "not_found"},
	} {
		doc := call(ctx, t, r, tc.name, tc.in)
		if !strings.Contains(doc, tc.want) {
			t.Errorf("missing %s in %.300s", tc.want, doc)
		}
	}
	if _, err := r.Call(ctx, "netdisco.device.get", args{"device": "192.0.2.10"}, operator.Grants{"collect": true}); !errors.Is(err, operator.ErrResult) {
		t.Fatalf("accepted wrong identity: %v", err)
	}
}

func TestRejectBeforeQuery(t *testing.T) {
	r, ctx := registry(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid query reached upstream") })
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		op   string
		in   args
		want error
	}{
		{t.Context(), "device.get", args{"device": "192.0.2.10"}, operator.ErrDenied},
		{cancelled, "device.get", args{"device": "192.0.2.10"}, context.Canceled},
		{ctx, "device.get", args{"device": "192.0.2.11"}, operator.ErrDenied},
		{ctx, "device.search", args{"name": "*"}, operator.ErrArguments},
		{ctx, "device.search", args{"name": "sw", "limit": 101}, operator.ErrArguments},
		{ctx, "node.locate", args{"ip": "198.51.100.1", "mac": "02:00:00:00:00:01"}, operator.ErrArguments},
		{ctx, "node.locate", args{"ip": "198.51.100.0/24"}, operator.ErrArguments},
		{ctx, "port.issues", args{"kind": "custom"}, operator.ErrArguments},
	} {
		if _, err := r.Call(tc.ctx, "netdisco."+tc.op, tc.in, operator.Grants{"collect": true}); !errors.Is(err, tc.want) {
			t.Errorf("%s %v: got %v, want %v", tc.op, tc.in, err, tc.want)
		}
	}
}

func TestConfigurationBoundaries(t *testing.T) {
	for _, body := range []string{
		strings.ReplaceAll(config, "https:", "http:"),
		strings.ReplaceAll(config, "lab", "other"),
		strings.ReplaceAll(config, ".invalid", ".invalid/gateway/t/lab"),
		strings.ReplaceAll(config, ".invalid", ".invalid/%74/lab"),
		strings.ReplaceAll(config, ".invalid", ".invalid/api/v1"),
		config + "---\nextra: true\n",
		config + "unknown: true\n",
		config + "discovery: {username: test, token: fixture-reader, single_device_verified: true}\n",
		config + "scope: [site=west]\n",
	} {
		_, err := netdisco.NewManaged([]byte(body), "lab", "/devices.yml", true)
		if err == nil || strings.Contains(err.Error(), "fixture-reader") {
			t.Fatalf("accepted invalid settings or leaked secrets: %v", err)
		}
	}
	const local = "inventory: /devices.yml\nscope: [site=west]\n"
	for _, suffix := range []string{"", "inventory: /devices.yml\n", "inventory: relative\nscope: [site=west]\n", local + "discovery: {token: writer}\n"} {
		if _, err := netdisco.NewPersonal([]byte(config + suffix)); err == nil {
			t.Error("unsafe personal settings")
		}
	}
}

func TestQueueWindowRejectsWrongDevice(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if q.Get("device") != "192.0.2.10" || q.Get("limit") != "2" {
			t.Error(q)
		}
		_, _ = io.WriteString(w, `[{"job":3,"device":"192.0.2.10","action":"discover"},{"job":2,"device":"192.0.2.11","action":"private"}]`)
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(path, []byte(inventory), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := "environment: lab\nurl: " + srv.URL + "\nread_token: fixture-reader\nread_username: reader\nmanagement:\n  admin_read: {username: admin, token: fixture-admin}\n"
	s, err := netdisco.NewManaged([]byte(cfg), "lab", path, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := operator.NewRegistry(s.Operations())
	if err != nil {
		t.Fatal(err)
	}
	scoped := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(_ string, d device.Device) bool { return d.Site == "west" })
	doc, err := r.Call(scoped, "netdisco.queue.jobs", args{"device": "192.0.2.10", "limit": 1}, operator.Grants{"collect": true})
	if !errors.Is(err, operator.ErrResult) || doc != nil {
		t.Fatalf("mismatched queue window reported as complete: %v", err)
	}
}
