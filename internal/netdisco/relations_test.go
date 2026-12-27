package netdisco_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/operator"
)

func TestAttributedRelations(t *testing.T) {
	const ip = "192.0.2.10"
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		var data string
		switch req.URL.Path {
		case "/api/v1/object/device/192.0.2.10/neighbors":
			if q.Get("vlan") != "100" || q.Get("hops") != "2" {
				t.Error(q)
			}
			data = `{"data":{"nodes":[{"ID":"192.0.2.10","INFOSTRING":"private"},{"ID":"192.0.2.11","LABEL":"private"}],"links":[{"FROMID":"192.0.2.10","TOID":"192.0.2.11","INFOSTRING":"private"},{"FROMID":"192.0.2.12","TOID":"192.0.2.10"},{"FROMID":"192.0.2.10","TOID":"192.0.2.10","SPEED":"10G","INFOSTRING":"private"}]}}`
		case "/api/v1/object/device/192.0.2.10/port/Gi1/neighbor":
			data = `{"ip":"192.0.2.11","name":"private"}`
		case "/api/v1/object/device/192.0.2.10/port/Gi1/properties":
			data = `{"ip":"192.0.2.10","port":"Gi1","raw_speed":"100","remote_dns":"private","pae_authsess_user":"private"}`
		case "/api/v1/object/device/192.0.2.10/port/Gi1/logs":
			data = `[{"ip":"192.0.2.10","port":"Gi1","log":"private","reason":"private","username":"private","action":"down"}]`
		case "/api/v1/object/device/192.0.2.10/ports":
			data = `[{"ip":"192.0.2.11","port":"private"}]`
		case "/api/v1/object/vlan/100/nodes":
			data = `[{"switch":"192.0.2.11","mac":"02:00:00:00:00:02","port":"private","vlan":"100"},{"switch":"192.0.2.10","mac":"02:00:00:00:00:01","port":"visible","vlan":"0100","port_remote_ip":"private"}]`
		case "/api/v1/search/node":
			if q.Get("archived") != "false" || q.Has("partial") {
				t.Error(q)
			}
			data = `{"macs":[{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","router_ip":"192.0.2.10","vrf":""},{"ip":"198.51.100.1","mac":"02:00:00:00:00:02","router_ip":"192.0.2.11","vrf":""}]}`
		case "/api/v1/search/device":
			if !slices.Equal(q["vendor"], []string{"first", "second"}) || q.Get("matchall") != "false" {
				t.Error(q)
			}
			data = `[{"ip":"192.0.2.11","name":"private"},{"ip":"192.0.2.10","name":"visible","log":"private"}]`
		case "/api/v1/search/port":
			data = `[{"ip":"192.0.2.11","port":"private"},{"ip":"192.0.2.10","port":"visible","properties":{"remote_dns":"private"}}]`
		default:
			t.Errorf("unexpected request %s", req.URL.Path)
		}
		_, _ = io.WriteString(w, data)
	})
	port := args{"device": ip, "port": "Gi1"}
	for _, tc := range []struct {
		name string
		in   args
		want string
	}{
		{"device.neighbors", args{"device": ip, "vlan": 100, "hops": 2, "limit": 1}, "10G"},
		{"port.properties", port, `"raw_speed":100`}, {"port.logs", port, `"action":"down"`},
		{"vlan.nodes", args{"vlan": 100, "limit": 1}, "visible"},
		{"node.search", args{"q": "198.51.100.1", "archived": false, "limit": 1}, "02:00:00:00:00:01"},
		{"device.search", args{"vendors": []any{"first", "second"}, "matchall": false, "limit": 1}, "visible"},
		{"port.search", args{"q": "100", "limit": 1}, "visible"},
	} {
		doc := call(ctx, t, r, tc.name, tc.in)
		if tc.name == "device.neighbors" && (!strings.Contains(doc, `"results":["192.0.2.10"]`) || strings.Contains(doc, "192.0.2.11") || strings.Contains(doc, "192.0.2.12")) {
			t.Errorf("unexpected topology: %s", doc)
		}
		if !strings.Contains(doc, tc.want) || strings.Contains(doc, "private") || strings.Contains(doc, "02:00:00:00:00:02") || strings.Contains(doc, `"truncated":true`) {
			t.Errorf("%s: %s", tc.name, doc)
		}
	}
	for _, tc := range []struct {
		name string
		args args
		want error
	}{
		{"device.ports", args{"device": ip}, operator.ErrResult}, {"port.neighbor", port, operator.ErrDenied},
		{"statistics", args{}, operator.ErrDenied},
	} {
		if _, err := r.Call(ctx, "netdisco."+tc.name, tc.args, operator.Grants{"collect": true}); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestManagementIsolation(t *testing.T) {
	const extra = "read_username: reader\nmanagement:\n  user: {username: writer, token: userkey}\n  service_accounts: {sensor: {}}\n"
	for _, bad := range []string{
		config + "tenant: lab\n" + extra,
		config + strings.ReplaceAll(extra, "sensor", "writer"),
		config + strings.ReplaceAll(extra, "sensor", "READER"),
		config + strings.ReplaceAll(extra, "userkey", "fixture-reader"),
		config + strings.ReplaceAll(extra, "read_username: reader\n", ""),
	} {
		if _, err := netdisco.NewManaged([]byte(bad), "lab", "inventory", false); err == nil {
			t.Fatal("accepted unsafe configuration")
		}
	}
	if _, err := netdisco.NewPersonal([]byte(config + "inventory: /inventory\nscope: [site=west]\n" + extra)); err == nil {
		t.Fatal("personal client accepted management")
	}
}

func TestImportEvidenceRequiresExactPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/api/v1/object/device/192.0.2.10" {
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10"}`)
			return
		}
		if req.URL.Path != "/api/v1/queue/jobs" {
			t.Error(req.URL.Path)
		}
		var jobs []args
		for j, payload := range []string{
			`[{"mac":"02:00:00:00:00:01","port":"Gi1"}]`,
			`[{"mac":"02:00:00:00:00:01","port":"Gi1","vlan":0,"extra":true}]`,
			`[{"mac":"02:00:00:00:00:01","port":"Gi1","vlan":1,"vlan":0}]`,
			`[{"vlan": 0, "mac":"02:00:00:00:00:01","port":"Gi1"}]`,
		} {
			jobs = append(jobs, args{"job": j + 1, "device": "192.0.2.10", "action": "macsuck", "username": "writer", "subaction": payload})
		}
		if err := json.NewEncoder(w).Encode(jobs); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	cfg := strings.ReplaceAll(config, "https://netdisco.invalid", srv.URL) + `management:
  import: {username: writer, token: fixture-writer}
  single_device_verified: true
`
	s, err := netdisco.NewManaged([]byte(cfg), "lab", "inventory", false)
	if err != nil {
		t.Fatal(err)
	}
	const review = `{"operation":"import_nodes","writer":"writer","device_ip":"192.0.2.10","input":{"nodes":[{"mac":"02:00:00:00:00:01","vlan":0,"port":"Gi1"}]}}`
	evidence, err := s.ObserveManagement(t.Context(), review, "ref.0.stamp")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(evidence)
	if err != nil || !strings.Contains(string(b), `"job":4`) || !strings.Contains(string(b), `"correlation":"candidate"`) {
		t.Fatalf("evidence=%s err=%v", b, err)
	}
}
