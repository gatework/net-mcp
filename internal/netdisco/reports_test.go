package netdisco_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Exercise the 2.117002 routes with synthetic rows. Counts, arrays and
// object joins must survive SDK decoding, projection and output validation.
type reportCase struct {
	name, permission, scope string
	in                      args
	query, row, want        string
}

func reportCases() []reportCase {
	const (
		online    = "online_read"
		sensitive = "sensitive_read"
		filter    = "device_filter"
		global    = "environment"
	)
	return []reportCase{
		{"device.deviceaddrnodns", online, filter, nil, "",
			`{"ip":"192.0.2.10","alias":"192.0.2.20","contact":"private"}`, `"alias":"192.0.2.20"`},
		{"device.devicebylocation", online, filter, nil, "",
			`{"ip":"192.0.2.10","location":"lab"}`, `"location":"lab"`},
		{"device.devicednsmismatch", online, filter, nil, "",
			`{"ip":"192.0.2.10","dns":"sw.invalid","contact":"private"}`, `"dns":"sw.invalid"`},
		{"device.deviceinventory", online, filter, args{"device": "192.0.2.10", "limit": 1}, "",
			`{"ip":"192.0.2.10","serial":"private","device_details":"private","version":"2.1"}`, `"version":"2.1"`},
		{"device.devicemultipleaddresses", online, filter, nil, "",
			`{"ip":"192.0.2.10","devname":"lab","contact":"private","count":"4"}`, `"count":4`},
		{"device.devicepoestatus", online, filter, nil, "",
			`{"ip":"192.0.2.10","module":2,"poe_power_committed":"15.4"}`, `"poe_power_committed":15.4`},
		{"device.devicesharedaddresses", online, global, nil, "",
			`{"alias":"192.0.2.200","count":"3"}`, `"count":3`},
		{"device.devicesmissingmodeloros", online, filter, nil, "",
			`{"ip":"192.0.2.10","model":null,"snmp_class":"private","serial":"private"}`, `"model":null`},
		{"device.portutilization", online, filter, args{"age_num": float64(2), "age_unit": "weeks"}, "age_num=2&age_unit=weeks",
			`{"ip":"192.0.2.10","ports_free":"23"}`, `"ports_free":23`},
		{"device.recentlyaddeddevices", online, filter, args{"since": "2 days"}, "since=2+days",
			`{"ip":"192.0.2.10","devname":"lab","contact":"private","serial":"private","os_ver":"3.2"}`, `"version":"3.2"`},
		{"ip.duplicateprivatenetworks", online, global, nil, "",
			`{"subnet":"10.0.0.0/24","count":2,"seen":["private"]}`, `"subnet":"10.0.0.0/24"`},
		{"ip.ipinventory", sensitive, global, args{"subnet": "198.51.100.0/24", "daterange": "2026-02-01 to 2026-03-01", "age_invert": false, "never": true, "upstream_limit": 32, "limit": 2},
			"subnet=198.51.100.0/24&daterange=2026-02-01+to+2026-03-01&age_invert=false&never=true&limit=32",
			`{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","active":"1","nbname":"private"}`, `"active":true`},
		{"ip.subnets", online, global, args{"subnet": "2001:db8::/64", "age_invert": true, "daterange": "2026-02-01 to 2026-03-01"},
			"subnet=2001:db8::/64&age_invert=true&daterange=2026-02-01+to+2026-03-01",
			`{"subnet":"2001:db8::/64","percent":"2.5"}`, `"percent":2.5`},
		{"node.nodemultiips", sensitive, filter, nil, "",
			`{"switch":"192.0.2.10","port":"p1","mac":"02:00:00:00:00:01","ip_count":"2"}`, `"ip_count":2`},
		{"node.nodesdiscovered", sensitive, filter, args{"remote_id": "edge & core", "remote_type": []any{"AP", "Phone"}, "aps": false, "phones": true, "matchall": false},
			"remote_id=edge+%26+core&remote_type=AP&remote_type=Phone&aps=false&phones=true&matchall=false",
			`{"ip":"192.0.2.10","port":"p1","remote_ip":"192.0.2.11","remote_id":"private","remote_type":"AP"}`, `"peer_type":"AP"`},
		{"port.duplexmismatch", online, filter, args{"device": "192.0.2.11"}, "",
			`{"left_ip":"192.0.2.10","left_port":"p1","right_ip":"192.0.2.11","right_port":"p2","right_duplex":"half"}`, `"peer_duplex":"half"`},
		{"port.halfduplex", online, filter, nil, "",
			`{"ip":"192.0.2.10","port":"p1","duplex":"half"}`, `"state":"half"`},
		{"port.portadmindown", online, filter, nil, "",
			`{"ip":"192.0.2.10","port":"p1","up_admin":"down","description":"private"}`, `"state":"down"`},
		{"port.portblocking", online, filter, nil, "",
			`{"ip":"192.0.2.10","port":"p1","stp":"blocking"}`, `"state":"blocking"`},
		{"port.portmultinodes", online, filter, args{"vlan": 100}, "vlan=100",
			`{"ip":"192.0.2.10","port":"p1","mac_count":"3"}`, `"mac_count":3`},
		{"port.portserrordisabled", online, filter, nil, "",
			`{"ip":"192.0.2.10","port":"p1","reason":"link-flap"}`, `"state":"link-flap"`},
		{"port.portssid.summary", sensitive, global, nil, "",
			`{"ssid":"guest","broadcast":"1","count":7}`, `"count":7`},
		{"port.portssid.detail", sensitive, filter, args{"ssid": ""}, "ssid=",
			`{"ip":"192.0.2.10","port":{"port":"Radio0"},"ssid":"","broadcast":0,"device":{"name":"private"}}`, `"port":"Radio0"`},
		{"port.portswithmostvlans", online, filter, args{"threshold": 0}, "threshold=0",
			`{"ip":"192.0.2.10","port":"p1","vlans":"8"}`, `"vlans":8`},
		{"port.portvlanmismatch", online, filter, nil, "",
			`{"left_ip":"192.0.2.10","left_port":"p1","left_vlans":["0100"],"right_ip":"192.0.2.11","right_port":"p2","right_vlans":["200"],"right_port_descr":"private"}`, `"vlans":["0100"]`},
		{"vlan.devicevlancount", online, filter, nil, "",
			`{"ip":"192.0.2.10","vlans":"5"}`, `"vlans":5`},
		{"vlan.vlaninventory", online, global, nil, "",
			`{"vlan":100,"description":"guest","dcount":"2","pcount":"4"}`, `"pcount":4`},
		{"vlan.vlanmultiplenames", online, global, nil, "",
			`{"vlan":100,"description":["guest","GUEST"]}`, `"description":["guest","GUEST"]`},
		{"vlan.vlansneverconfigured", online, filter, args{"chunk_size": 4}, "chunk_size=4",
			`{"ip":"192.0.2.10","vlans":["3,4"]}`, `"vlans":["3,4"]`},
		{"vlan.vlansonlyuplinks", online, filter, args{"chunk_size": 8}, "chunk_size=8",
			`{"ip":"192.0.2.10","vlans":["10,20"]}`, `"vlans":["10,20"]`},
		{"vlan.vlansunused", online, filter, args{"chunk_size": 2, "since": "3 months"}, "chunk_size=2&since=3+months",
			`{"ip":"192.0.2.10","vlans":["7,8","9"]}`, `"vlans":["7,8","9"]`},
		{"wireless.apchanneldist", online, global, nil, "",
			`{"channel":36,"ch_count":"8"}`, `"ch_count":8`},
		{"wireless.apclients", online, filter, nil, "",
			`{"ip":"192.0.2.10","ports":{"port":"Radio1","name":"private"},"mac_count":"9"}`, `"port":"Radio1"`},
		{"wireless.apradiochannelpower", online, filter, nil, "",
			`{"ip":"192.0.2.10","port":"Radio0","channel":36,"power2":"10.8","descr":"private"}`, `"power_dbm":10.8`},
		{"wireless.ssidinventory", sensitive, global, nil, "",
			`{"ssid":"staff","broadcast":"0","count":8}`, `"broadcast":false`},
	}
}

func TestReportOperations(t *testing.T) {
	t.Parallel()
	cases := reportCases()
	replies := make(map[string]string, len(cases))
	paths := make(map[string]bool)
	for _, tc := range cases {
		name := strings.TrimSuffix(strings.TrimSuffix(tc.name, ".summary"), ".detail")
		path := "/api/v1/report/" + strings.ReplaceAll(name, ".", "/")
		paths[path] = true
		query, err := url.ParseQuery(tc.query)
		if err != nil {
			t.Fatal(err)
		}
		replies[path+"?"+query.Encode()] = "[" + tc.row + "]"
	}
	if len(paths) != 34 || len(replies) != 35 {
		t.Fatalf("tested %d routes and %d variants", len(paths), len(replies))
	}
	// Each distinct request must be made exactly once, including the
	// difference between omitting the SSID and sending an empty value.
	var mu sync.Mutex
	t.Cleanup(func() {
		if len(replies) != 0 {
			t.Errorf("%d report variants never requested", len(replies))
		}
	})
	r, _ := registry(t, func(w http.ResponseWriter, req *http.Request) {
		key := req.URL.Path + "?" + req.URL.Query().Encode()
		mu.Lock()
		body, found := replies[key]
		delete(replies, key)
		mu.Unlock()
		if !found || req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer fixture-reader" {
			t.Errorf("unexpected report request %s %s", req.Method, req.URL)
			http.NotFound(w, req)
			return
		}
		_, _ = io.WriteString(w, body)
	})
	personal, err := netdisco.NewPersonal([]byte(config + "inventory: /devices.yml\nscope: [site=west]\n"))
	if err != nil {
		t.Fatal(err)
	}
	local := make(map[string]bool)
	for _, op := range personal.Operations() {
		local[op.ID] = true
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			name := "report." + tc.name
			op, ok := r.Lookup("netdisco." + name)
			if !ok || op.Effect != "collect" {
				t.Fatalf("missing read operation %s", name)
			}
			permission, scope := op.ManagedAccess()
			if permission != tc.permission || scope != tc.scope {
				t.Fatalf("got permission=%s scope=%s", permission, scope)
			}
			if local[op.ID] != (tc.permission == "online_read" && tc.scope == "device_filter") {
				t.Fatal("unexpected personal access")
			}
			ctx := op.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module == "netdisco" })
			doc := call(ctx, t, r, name, tc.in)
			var result struct {
				Page struct {
					Rows []json.RawMessage `json:"results"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(doc), &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Page.Rows) != 1 || !strings.Contains(string(result.Page.Rows[0]), tc.want) || strings.Contains(doc, `"private"`) {
				t.Fatalf("unexpected projection: %s", doc)
			}
		})
	}
}

func TestReportGuardBeforeRequest(t *testing.T) {
	t.Parallel()
	r, scoped := registry(t, func(http.ResponseWriter, *http.Request) { t.Error("disallowed report reached Netdisco") })
	grants := operator.Grants{"collect": true}
	for _, tc := range reportCases() {
		if tc.scope != "environment" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := r.Call(scoped, "netdisco.report."+tc.name, tc.in, grants); !errors.Is(err, operator.ErrDenied) {
				t.Fatalf("limited inventory allowed global data: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name, report string
		in           args
	}{
		{"missing subnet", "ip.ipinventory", nil},
		{"malformed subnet", "ip.subnets", args{"subnet": "all"}},
		{"ipv6 never", "ip.ipinventory", args{"subnet": "2001:db8::/64", "never": true}},
		{"invalid date", "ip.subnets", args{"daterange": "2026-02-31 to 2026-04-01"}},
		{"reversed date", "ip.subnets", args{"daterange": "2026-02-01 to 2026-01-01"}},
		{"zero chunk", "vlan.vlansunused", args{"chunk_size": 0}},
		{"bad interval", "vlan.vlansunused", args{"since": "some time"}},
		{"unknown age unit", "device.portutilization", args{"age_unit": "seconds"}},
		{"oversized limit", "device.deviceinventory", args{"limit": 101}},
		{"missing detail filter", "port.portssid.detail", nil},
		{"SSID in summary", "port.portssid.summary", args{"ssid": ""}},
		{"empty types", "node.nodesdiscovered", args{"remote_type": []string{}}},
		{"global narrowed by device", "vlan.vlaninventory", args{"device": "192.0.2.10"}},
		{"custom query", "device.deviceinventory", args{"query": "select 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module == "netdisco" })
			if _, err := r.Call(ctx, "netdisco.report."+tc.report, tc.in, grants); !errors.Is(err, operator.ErrArguments) {
				t.Fatalf("unexpected validation outcome: %v", err)
			}
		})
	}
	_, err := r.Call(scoped, "netdisco.report.device.deviceinventory", args{"device": "192.0.2.11"}, grants)
	if !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("accepted out-of-scope device: %v", err)
	}
}

func TestReportVisibleRows(t *testing.T) {
	t.Parallel()
	r, scoped := registry(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/v1/report/device/devicebylocation":
			_, _ = io.WriteString(w, `[
				{"ip":"192.0.2.11","location":"private"},
				{"ip":"192.0.2.10","location":"lab"},
				{"ip":"invalid","location":"private"},
				{"ip":"192.0.2.12","location":"private"}
			]`)
		case "/api/v1/report/port/duplexmismatch", "/api/v1/report/port/portvlanmismatch":
			_, _ = io.WriteString(w, `[
				{"left_ip":"192.0.2.10","left_port":"p1","right_ip":"192.0.2.11","right_port":"private"},
				{"left_ip":"192.0.2.11","left_port":"private","right_ip":"192.0.2.10","right_port":"p1"},
				{"left_ip":"192.0.2.10","left_port":"p1","right_port":"private"}
			]`)
		case "/api/v1/report/node/nodesdiscovered":
			_, _ = io.WriteString(w, `[
				{"ip":"192.0.2.10","port":"p1","remote_ip":"192.0.2.11","remote_port":"private"},
				{"ip":"192.0.2.11","port":"private","remote_ip":"192.0.2.10"},
				{"ip":"192.0.2.10","port":"p1","remote_port":"private"}
			]`)
		case "/api/v1/report/device/deviceinventory":
			_, _ = io.WriteString(w, `[{"ip":"192.0.2.10","model":"`+strings.Repeat("X", 64<<10)+`"}]`)
		case "/api/v1/report/ip/ipinventory":
			_, _ = io.WriteString(w, `[{"ip":"198.51.100.1"}]`)
		default:
			http.NotFound(w, req)
		}
	})
	for _, name := range []string{"port.duplexmismatch", "port.portvlanmismatch", "node.nodesdiscovered"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doc := call(scoped, t, r, "report."+name, args{"device": "192.0.2.10"})
			if !strings.Contains(doc, `"results":[]`) || strings.Contains(doc, "private") {
				t.Fatal(doc)
			}
		})
	}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module == "netdisco" })
	for _, tc := range []struct {
		name string
		all  bool
		in   args
		want string
	}{
		{"filter before limit", false, args{"limit": 1}, `"truncated":false`},
		{"target before limit", true, args{"device": "192.0.2.10", "limit": 1}, `"truncated":false`},
		{"truncate visible", true, args{"limit": 1}, `"truncated_by":"count"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			auth := scoped
			if tc.all {
				auth = ctx
			}
			doc := call(auth, t, r, "report.device.devicebylocation", tc.in)
			if !strings.Contains(doc, tc.want) || !strings.Contains(doc, `"count":1`) {
				t.Fatal(doc)
			}
			if (!tc.all || tc.in["device"] != nil) && (strings.Contains(doc, "private") || !strings.Contains(doc, `"location":"lab"`)) {
				t.Fatal(doc)
			}
		})
	}
	oversize := call(scoped, t, r, "report.device.deviceinventory", nil)
	if !strings.Contains(oversize, `"truncated_by":"bytes"`) || !strings.Contains(oversize, `"results":[]`) {
		t.Fatal("report emitted a partial or oversized row")
	}
	doc := call(ctx, t, r, "report.ip.ipinventory", args{"subnet": "198.51.100.0/24", "upstream_limit": 1})
	if !strings.Contains(doc, `"truncated_by":"upstream_limit"`) {
		t.Fatal(doc)
	}
}
