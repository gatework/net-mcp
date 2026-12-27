package netdisco_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Check both the schema advertised to MCP clients and the provider when
// invoked directly. Neither may silently broaden an invalid filter.
func TestSearchConstraints(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid search reached upstream")
		_, _ = io.WriteString(w, "[]")
	}))
	defer srv.Close()
	cfg := strings.ReplaceAll(config, "https://netdisco.invalid", srv.URL) + "read_username: reader\nmanagement:\n  admin_read: {username: admin, token: fixture-admin}\n"
	s, err := netdisco.NewManaged([]byte(cfg), "lab", "inventory", false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := operator.NewRegistry(s.Operations())
	if err != nil {
		t.Fatal(err)
	}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	reject := func(id string, in args) {
		t.Helper()
		op, ok := r.Lookup(id)
		if !ok {
			t.Fatal("missing operation", id)
		}
		if err := r.ValidateArguments(id, in); !errors.Is(err, operator.ErrArguments) {
			t.Errorf("%s schema accepted %v: %v", id, in, err)
		}
		if _, err := op.Invoke(ctx, in); !errors.Is(err, operator.ErrArguments) {
			t.Errorf("%s handler accepted %v: %v", id, in, err)
		}
	}
	const search = "netdisco.device.search"
	reject(search, args{"limit": 1, "matchall": true})
	reject(search, args{"q": "sw", "ip": "192.0.2.10"})
	reject(search, args{"q": "0"})
	reject(search, args{"q": " 0 "})
	reject(search, args{"q": " false "})
	reject(search, args{"name": "false"})
	reject(search, args{"models": []string{"false"}})
	reject(search, args{"vendors": []string{"lab", " "}})
	reject("netdisco.device.neighbors", args{"device": "192.0.2.10", "vlan": 0})
	reject(search, args{"name": "0", "vendor": "test"})
	reject(search, args{"vendors": []string{"0"}})
	reject(search, args{"layers": []string{"2", "8"}})
	reject(search, args{"vendors": []any{}})
	reject(search, args{"name": 123})
	reject(search, args{"unknown": "sw"})
	op, _ := r.Lookup(search)
	for _, mac := range []string{"bad", "00:00:00:00:00:00"} {
		if _, err := op.Invoke(ctx, args{"mac": mac}); !errors.Is(err, operator.ErrArguments) {
			t.Errorf("invalid MAC: %v", err)
		}
	}
	for _, key := range []string{"name", "location", "dns", "description", "mac", "model", "vendor", "models", "vendors", "os", "os_ver", "layers"} {
		var value any = "test"
		if slices.Contains([]string{"models", "vendors", "os", "os_ver", "layers"}, key) {
			value = []string{"test"}
		}
		reject(search, args{"q": "sw", key: value})
		reject(search, args{"ip": "192.0.2.10", "matchall": false, key: value})
	}
	for _, key := range []string{"device", "action", "backend", "port", "status", "username", "userip"} {
		reject("netdisco.queue.jobs", args{key: "0"})
	}
	for _, in := range []args{
		{"vendors": []string{"0", "lab"}}, {"q": "sw", "limit": 1, "matchall": false}, {"ip": "192.0.2.10", "matchall": false},
		{"ip": "192.0.2.10", "vendor": "test"}, {"ip": "192.0.2.10", "name": "sw", "matchall": true},
		{"name": "sw", "vendors": []string{"test"}, "matchall": false},
	} {
		if err := r.ValidateArguments(search, in); err != nil {
			t.Errorf("rejected valid device search %v: %v", in, err)
		}
	}
	if err := r.ValidateArguments("netdisco.queue.jobs", args{"port": "00"}); err != nil {
		t.Error("non-zero filter rejected", err)
	}
}

func TestScopedSearchBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                     string
		lastPage, visible, count int
		reason                   string
	}{
		{"full hidden", 100, 0, 0, "scan_budget"},
		{"full visible", 100, 1, 1, "scan_budget"},
		{"short hidden", 99, 0, 0, ""},
		{"short visible", 99, 1, 1, ""},
		{"visible limit first", 100, 2, 1, "count"},
		{"byte limit first", 100, 1, 0, "bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
				offset := int(requests.Add(1)-1) * 100
				q := req.URL.Query()
				if q.Get("q") != "sw" || q.Get("limit") != "100" || q.Get("offset") != strconv.Itoa(offset) {
					t.Error(q)
				}
				count, visible := 100, 0
				if offset == 400 {
					count, visible = tc.lastPage, tc.visible
				}
				rows := make([]args, count)
				for i := range rows {
					rows[i] = args{"ip": fmt.Sprintf("2001:db8::%x", offset+i+1), "name": "private"}
					if i < visible {
						rows[i] = args{"ip": []string{"192.0.2.10", "192.0.2.99"}[i], "name": "visible"}
						if tc.reason == "bytes" {
							rows[i]["model"] = strings.Repeat("x", 64<<10)
						}
					}
				}
				if err := json.NewEncoder(w).Encode(rows); err != nil {
					t.Error(err)
				}
			})
			doc := call(ctx, t, r, "device.search", args{"q": "sw", "limit": 1})
			var got struct {
				Result struct {
					Count     int    `json:"count"`
					Truncated bool   `json:"truncated"`
					Reason    string `json:"truncated_by"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(doc), &got); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 5 || got.Result.Count != tc.count || got.Result.Truncated != (tc.reason != "") || got.Result.Reason != tc.reason || strings.Contains(doc, "private") || strings.Contains(doc, "2001:db8:") {
				t.Fatalf("%d requests: %s", requests.Load(), doc)
			}
		})
	}
}

func TestArchivedNodeSearch(t *testing.T) {
	t.Parallel()
	const (
		active   = `{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","router_ip":"192.0.2.10","vrf":"","active":true}`
		archived = `{"ip":"198.51.100.1","mac":"02:00:00:00:00:02","router_ip":"192.0.2.10","vrf":"blue","active":false}`
		hidden   = `{"ip":"198.51.100.1","mac":"02:00:00:00:00:03","router_ip":"192.0.2.11","vrf":"internal","active":false}`
		nbt      = `{"ip":"198.51.100.1","mac":"02:00:00:00:00:04","nbname":"old","nbuser":"private","active":false}`
	)
	r, scoped := registry(t, func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		if query.Get("archived") != "true" {
			t.Error(query)
		}
		if query.Get("q") == "198.51.100.1" {
			_, _ = io.WriteString(w, `{"macs":[`+active+","+archived+","+hidden+","+nbt+`]}`)
		} else {
			_, _ = io.WriteString(w, `{"ips":[`+active+","+archived+","+hidden+`],"netbios":[`+nbt+`]}`)
		}
	})
	full := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	for _, query := range []string{"198.51.100.1", "02:00:00:00:00:01"} {
		for _, ctx := range []context.Context{scoped, full} {
			doc := call(ctx, t, r, "node.search", args{"q": query, "archived": true})
			var got struct {
				Result struct {
					Rows []args `json:"results"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(doc), &got); err != nil {
				t.Fatal(err)
			}
			rows := got.Result.Rows
			if len(rows) < 2 || rows[0]["active"] != true || rows[0]["vrf"] != "" || rows[1]["active"] != false || rows[1]["vrf"] != "blue" || strings.Contains(doc, "private") {
				t.Errorf("incorrect IP/VRF projection: %s", doc)
			}
			if ctx == scoped {
				if len(rows) != 2 || strings.Contains(doc, "internal") || strings.Contains(doc, "old") {
					t.Errorf("hidden binding exposed: %s", doc)
				}
			} else if len(rows) != 4 || rows[3]["kind"] != "netbios" || rows[3]["active"] != false || rows[3]["vrf"] != nil {
				t.Errorf("incorrect NetBIOS projection: %s", doc)
			}
		}
	}
}

func TestNodeSearchUnknownBinding(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"macs":[{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","router_ip":"192.0.2.10","vrf":null,"active":null}]}`)
	})
	doc := call(ctx, t, r, "node.search", args{"q": "198.51.100.1", "archived": true})
	if !strings.Contains(doc, `"kind":"address"`) || strings.Contains(doc, `"active"`) {
		t.Fatalf("unknown activity is not an archived binding: %s", doc)
	}
	if strings.Contains(doc, `"vrf"`) {
		t.Fatalf("unknown VRF reported as the default: %s", doc)
	}
}

func TestNodeSearchManufacturerScope(t *testing.T) {
	t.Parallel()
	r, _ := registry(t, func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if q.Get("show_vendor") != "true" {
			t.Errorf("wrong vendor request %v", q)
		}
		const visible = `{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","router_ip":"192.0.2.10","vrf":"","manufacturer":{"company":"Vendor A","range":"private"}}`
		if q.Get("q") == "sensor" {
			_, _ = io.WriteString(w, `{"macs":[`+visible+`,
				{"ip":"198.51.100.2","mac":"02:00:00:00:00:02","router_ip":"192.0.2.11","vrf":"","manufacturer":{"company":"private"}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"ips":[`+visible+`],
			"netbios":[{"mac":"02:00:00:00:00:01","nbname":"host","manufacturer":{"company":"Vendor B","range":"private"}}],
			"wireless":[{"mac":"02:00:00:00:00:01","ssid":"lab","manufacturer":{"company":"Vendor C","range":"private"}}]}`)
	})
	for _, tc := range []struct {
		name, query string
		full        bool
		want        string
	}{
		{"scoped address", "sensor", false, "Vendor A"},
		{"scoped MAC", "02:00:00:00:00:01", false, "Vendor A"},
		{"global NetBIOS", "02:00:00:00:00:01", true, "Vendor B"},
		{"global wireless", "02:00:00:00:00:01", true, "Vendor C"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
				return module == "netdisco" && (tc.full || d.Site == "west")
			})
			doc := call(ctx, t, r, "node.search", args{"q": tc.query, "show_vendor": true})
			if !strings.Contains(doc, tc.want) || strings.Contains(doc, "private") || (!tc.full && (strings.Contains(doc, "Vendor B") || strings.Contains(doc, "Vendor C"))) {
				t.Errorf("vendor projection: %s", doc)
			}
		})
	}
}

func TestInactiveSightings(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		rows := `[{"switch":"192.0.2.10","port":"Gi1","mac":"02:00:00:00:00:01","vlan":"100","active":false}]`
		if req.URL.Path == "/api/v1/search/node" {
			rows = `{"sightings":` + rows + "}"
		}
		_, _ = io.WriteString(w, rows)
	})
	for _, tc := range []struct {
		name string
		in   args
	}{
		{"port.nodes", args{"device": "192.0.2.10", "port": "Gi1"}},
		{"port.active_nodes", args{"device": "192.0.2.10", "port": "Gi1"}},
		{"device.nodes", args{"device": "192.0.2.10", "active_only": true}},
		{"vlan.nodes", args{"vlan": 100, "active_only": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, err := r.Call(ctx, "netdisco."+tc.name, tc.in, operator.Grants{"collect": true})
			if !errors.Is(err, operator.ErrResult) || doc != nil {
				t.Errorf("inactive row accepted for active lookup: %v", err)
			}
		})
	}
	doc := call(ctx, t, r, "node.locate", args{"mac": "02:00:00:00:00:01"})
	if !strings.Contains(doc, `"results":[]`) || strings.Contains(doc, "netdisco.port.get") {
		t.Fatalf("inactive sighting became an actionable location: %s", doc)
	}
	history := call(ctx, t, r, "vlan.nodes", args{"vlan": 100, "active_only": false})
	if !strings.Contains(history, `"active":false`) {
		t.Fatal("explicit history lookup lost inactive row")
	}
}

func TestTypedSearchArguments(t *testing.T) {
	t.Parallel()
	type filter string
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if q.Get("name") != "sw" || q.Has("model") || !slices.Equal(q["vendor"], []string{"0", "lab"}) {
			t.Errorf("validated arguments lost on the wire: %v", q)
		}
		_, _ = io.WriteString(w, `[{"ip":"192.0.2.10"},{"ip":"192.0.2.99"}]`)
	})
	for _, limit := range []any{int64(1), json.Number("1e0")} {
		doc := call(ctx, t, r, "device.search", args{
			"name": filter("sw"), "vendors": []filter{"0", "lab"}, "limit": limit,
		})
		if !strings.Contains(doc, `"count":1`) || !strings.Contains(doc, `"truncated_by":"count"`) {
			t.Errorf("limit %T ignored: %s", limit, doc)
		}
	}
}

func TestSearchValidatesWholePage(t *testing.T) {
	t.Parallel()
	rows := make([]string, 101)
	for i := range rows {
		rows[i] = fmt.Sprintf(`{"ip":"2001:db8::%x"}`, i+1)
	}
	const (
		device = `{"ip":"192.0.2.10"}`
		node   = `{"switch":"192.0.2.10","vlan":"0100","port":"Gi1","mac":"02:00:00:00:00:01"}`
	)
	for _, tc := range []struct {
		name, id string
		in       args
		rows     string
	}{
		{"missing sighting VLAN", "device.nodes", args{"device": "192.0.2.10", "limit": 1},
			node + `,{"switch":"192.0.2.10","port":"Gi1","mac":"02:00:00:00:00:02"}`},
		{"missing tag flag", "device.port_vlans", args{"device": "192.0.2.10"},
			`{"ip":"192.0.2.10","port":"Gi1","vlan":100,"native":true}`},
		{"mismatched VLAN", "vlan.nodes", args{"vlan": 100, "limit": 1},
			node + "," + node + `,{"switch":"192.0.2.10","vlan":"101"}`},
		{"malformed IP", "device.search", args{"q": "sw", "limit": 1},
			device + `,{"ip":"192.0.2.99"},{"ip":"invalid"}`},
		{"duplicate canonical address", "device.search", args{"q": "sw", "limit": 1},
			device + `,{"ip":"::ffff:192.0.2.10"}`},
		{"oversized page", "device.search", args{"q": "sw", "limit": 1},
			strings.Join(rows, ",")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, ctx := registry(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "["+tc.rows+"]")
			})
			doc, err := r.Call(ctx, "netdisco."+tc.id, tc.in, operator.Grants{"collect": true})
			if !errors.Is(err, operator.ErrResult) || doc != nil {
				t.Fatalf("partial result for an invalid page: %v, %v", doc, err)
			}
		})
	}
}

func TestSearchRejectsDuplicateAcrossPages(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("offset") == "100" {
			_, _ = io.WriteString(w, `[{"ip":"::ffff:192.0.2.10"}]`)
			return
		}
		rows := []args{{"ip": "192.0.2.10"}}
		for i := range 99 {
			rows = append(rows, args{"ip": fmt.Sprintf("2001:db8::%x", i+1)})
		}
		if err := json.NewEncoder(w).Encode(rows); err != nil {
			t.Error(err)
		}
	})
	doc, err := r.Call(ctx, "netdisco.device.search", args{"q": "sw"}, operator.Grants{"collect": true})
	if doc != nil || !errors.Is(err, operator.ErrResult) {
		t.Fatalf("partially accepted duplicate identity, err=%v", err)
	}
}
