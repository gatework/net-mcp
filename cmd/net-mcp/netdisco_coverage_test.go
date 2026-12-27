package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Cross-check the independently pinned route list, documented access and
// actually registered handlers. A renamed operation or weakened scope fails CI.
func TestNetdiscoCoverage(t *testing.T) {
	requests := make(chan string, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requests <- r.Method + " " + r.URL.EscapedPath():
		default:
			t.Error("unexpected extra request")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer up.Close()
	cfg := "environment: lab\nurl: " + up.URL + "\nread_token: integration-reader-token\n" + ndDiscovery + managementFixture
	s, err := netdisco.NewManaged([]byte(cfg), "lab", "inventory", true)
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Operations()
	ops = append(ops, s.ChangeOperations(nil)...)
	ops = append(ops, s.ManagementOperations(func(context.Context, string, string, string) (map[string]any, error) { return nil, operator.ErrDenied })...)
	r, err := operator.NewRegistry(ops)
	if err != nil {
		t.Fatal(err)
	}
	entries := netdiscoMatrix(t)
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	covered := map[string]bool{}
	changes := map[string]bool{}
	for _, row := range entries {
		if row[3] == "internal" {
			if row[0] != "POST /login" && row[0] != "GET /logout" {
				t.Fatalf("unexpected internal route %s", row[0])
			}
			continue
		}
		for _, name := range matrixNames(row[2]) {
			id := "netdisco." + name
			op, ok := r.Lookup(id)
			p, scope := op.ManagedAccess()
			if !ok || p != row[3] || scope != row[4] {
				t.Fatalf("%s: got %s/%s, want %s/%s", id, p, scope, row[3], row[4])
			}
			covered[id] = true
			if row[4] == "change" {
				changes[id] = true
			}
		}
		if row[4] == "change" {
			continue
		}
		verifyReadRoute(ctx, t, r, requests, row)
	}
	for _, op := range ops {
		if !covered[op.ID] {
			t.Errorf("undocumented operation %s", op.ID)
		}
	}
	if reads := len(covered) - len(changes); reads != 74 || len(changes) != 26 {
		t.Errorf("covered %d queries and %d change operations, want 74 and 26", reads, len(changes))
	}
}

func matrixNames(name string) []string {
	names := []string{name}
	if base, ok := strings.CutSuffix(name, ".prepare"); ok {
		names = append(names, base+".verify")
		if base != "token_issue.change" {
			names = append(names, base+".execute")
		}
	}
	return names
}

func netdiscoMatrix(t *testing.T) [][]string {
	t.Helper()
	data, err := os.ReadFile("../../testdata/netdisco/operations-2.117002.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest []struct{ Method, Path string }
	if json.Unmarshal(data, &manifest) != nil || len(manifest) != 79 {
		t.Fatal("invalid 2.117002 manifest")
	}
	paths := map[string]bool{}
	for _, entry := range manifest {
		key := entry.Method + " " + entry.Path
		if _, exists := paths[key]; exists {
			t.Fatalf("duplicate upstream route %s", key)
		}
		paths[key] = false
	}
	doc, err := os.ReadFile("../../docs/netdisco-coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	var entries [][]string
	for line := range strings.SplitSeq(string(doc), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		row := strings.Split(strings.Trim(line, "| `"), "` | `")
		if _, ok := paths[row[0]]; !ok || len(row) != 6 || row[1] == "" || row[5] == "" {
			t.Fatalf("unmatched matrix row %q", line)
		}
		paths[row[0]] = true
		entries = append(entries, row)
	}
	for key, seen := range paths {
		if !seen {
			t.Errorf("missing %s", key)
		}
	}
	return entries
}

func verifyReadRoute(ctx context.Context, t *testing.T, r *operator.Registry, requests <-chan string, row []string) {
	t.Helper()
	args := readFixtureArgs("netdisco_" + strings.ReplaceAll(row[2], ".", "_"))
	if row[2] == "port.issues" {
		args["kind"] = map[string]string{"Reports.DuplexMismatches": "duplex_mismatch", "Reports.VLANMismatches": "vlan_mismatch", "Reports.BlockingPorts": "stp_blocking", "Reports.ErrorDisabledPorts": "error_disabled"}[row[1]]
	}
	doc, err := r.Call(ctx, "netdisco."+row[2], args, operator.Grants{"collect": true})
	if err != nil {
		t.Fatalf("%s: %v", row[2], err)
	}
	issues, _ := doc["issues"].([]ndArgs)
	if doc["status"] != "failed" || doc["result"] != nil || len(issues) != 1 || issues[0]["code"] != "not_found" {
		t.Errorf("%s: unexpected 404 projection: %v", row[2], doc)
	}
	port, _ := args["port"].(string)
	expected := strings.NewReplacer("{ip}", "192.0.2.10", "{port}", strings.ReplaceAll(port, "/", "%2F"), "{vlan}", "100").Replace(row[0])
	select {
	case got := <-requests:
		if got != expected {
			t.Errorf("%s reached %q, want %q", row[2], got, expected)
		}
	default:
		t.Errorf("%s did not issue a request", row[2])
	}
}

func readFixtureArgs(tool string) ndArgs {
	const ip = "192.0.2.10"
	switch tool {
	case "netdisco_node_locate":
		return ndArgs{"ip": "198.51.100.1"}
	case "netdisco_device_search":
		return ndArgs{"name": "switch-a"}
	case "netdisco_port_search", "netdisco_vlan_search":
		return ndArgs{"q": "100"}
	case "netdisco_node_search":
		return ndArgs{"q": "02:00:00:00:00:01"}
	case "netdisco_vlan_nodes":
		return ndArgs{"vlan": 100}
	case "netdisco_port_issues":
		return ndArgs{"kind": "duplex_mismatch"}
	case "netdisco_port_ssids", "netdisco_port_wireless":
		return ndArgs{"device": ip, "port": "Radio0"}
	case "netdisco_port_neighbor":
		return ndArgs{"device": ip, "port": "Gi1/0/2"}
	case "netdisco_report_ip_ipinventory", "netdisco_report_ip_subnets":
		return ndArgs{"subnet": "198.51.100.0/24"}
	case "netdisco_report_device_portutilization":
		return ndArgs{"age_num": 2, "age_unit": "weeks"}
	case "netdisco_report_device_recentlyaddeddevices":
		return ndArgs{"since": "1 day"}
	case "netdisco_report_node_nodesdiscovered":
		return ndArgs{"remote_type": []string{"fixture-sensor"}, "remote_id": "fixture-endpoint", "matchall": true}
	case "netdisco_report_port_portmultinodes":
		return ndArgs{"vlan": 100}
	case "netdisco_report_port_portswithmostvlans":
		return ndArgs{"threshold": 1}
	case "netdisco_report_port_portssid_detail":
		return ndArgs{"ssid": "fixture-wifi"}
	case "netdisco_report_vlan_vlansneverconfigured", "netdisco_report_vlan_vlansonlyuplinks":
		return ndArgs{"chunk_size": 1}
	case "netdisco_report_vlan_vlansunused":
		return ndArgs{"chunk_size": 1, "since": "1 month"}
	}
	if strings.HasPrefix(tool, "netdisco_device_") {
		return ndArgs{"device": ip}
	}
	if strings.HasPrefix(tool, "netdisco_port_") {
		return ndArgs{"device": ip, "port": "Gi1/0/1"}
	}
	return ndArgs{}
}
