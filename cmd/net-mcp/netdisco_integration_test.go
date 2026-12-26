//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// TestNetdiscoIntegration is driven exclusively by scripts/verify-netdisco.
// Resolve the ephemeral address from our disposable Compose project.
func TestNetdiscoIntegration(t *testing.T) {
	if !strings.HasPrefix(os.Getenv("COMPOSE_PROJECT_NAME"), "net-mcp-netdisco-") {
		t.Skip("use make verify-netdisco")
	}
	port, err := exec.CommandContext(t.Context(), "docker", "compose", "port", "web", "5000").Output()
	if err != nil || !strings.HasPrefix(string(port), "127.0.0.1:") {
		t.Fatalf("missing loopback fixture: %s %v", port, err)
	}
	base := "http://" + strings.TrimSpace(string(port))
	f := ndServer(t, base, ndDiscovery)
	s := f.session(t, "admin", netdiscoEndpoint)
	viewer := f.session(t, "noc", netdiscoEndpoint)
	// Read seeded topology before the worker replaces the synthetic neighbor.
	management := verifyNetdiscoReads(t, base)
	const ip = "192.0.2.10"
	ref := ndArgs{"device": ip, "port": "Gi1/0/1"}
	for _, tc := range []struct {
		name, tool string
		args       ndArgs
		contains   string
	}{
		{"search", "device_search", ndArgs{"name": "switch-a"}, "switch-a.invalid"},
		{"device", "device_get", ndArgs{"device": ip}, "last_macsuck"},
		{"ip", "node_locate", ndArgs{"ip": "198.51.100.1"}, "Gi1/0/1"},
		{"mac", "node_locate", ndArgs{"mac": "02:00:00:00:00:01"}, "Gi1/0/1"},
		{"port", "port_get", ref, `"vlan":100`},
		{"nodes", "port_nodes", ref, "02:00:00:00:00:01"},
		{"duplex", "port_issues", ndArgs{"kind": "duplex_mismatch"}, "192.0.2.11"},
		{"VLAN", "port_issues", ndArgs{"kind": "vlan_mismatch"}, "n:200"},
		{"disabled", "port_issues", ndArgs{"kind": "error_disabled"}, "loopback"},
		{"STP", "port_issues", ndArgs{"kind": "stp_blocking"}, `"detail":"blocking"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ndCall(t, s, "netdisco_"+tc.tool, tc.args, "ok")
			b, _ := json.Marshal(got)
			if !strings.Contains(string(b), tc.contains) {
				t.Fatalf("missing %s in %s", tc.contains, b)
			}
		})
	}
	located := ndCall(t, viewer, "netdisco_node_locate", ndArgs{"ip": "198.51.100.1"}, "ok")
	if located["result"].(ndArgs)["count"] != float64(1) {
		t.Fatalf("scoped IP location: %v", located)
	}
	scoped := ndCall(t, viewer, "netdisco_port_issues", ndArgs{"kind": "duplex_mismatch"}, "ok")
	if scoped["result"].(ndArgs)["count"] != float64(0) {
		t.Fatal("cross-site link exposed")
	}
	tenant := ndServer(t, base, "tenant: lab\n"+ndDiscovery)
	ts := tenant.session(t, "admin", netdiscoEndpoint)
	if ndCall(t, ts, "netdisco_device_get", ndArgs{"device": ip}, "ok")["result"].(ndArgs)["name"] != "tenant-switch" {
		t.Fatal("tenant scope")
	}
	ndCall(t, ts, "netdisco_change_prepare", ndArgs{"device_id": "sw1", "request_id": "test1"}, "requires_operator")
	id := ndPrepare(t, s, "test1")
	f.approve(t, id, time.Minute)
	ndCall(t, s, "netdisco_change_execute", id, "accepted")
	verify := func(status string) {
		t.Helper()
		r := ndCall(t, s, "netdisco_change_verify", id, "accepted")
		v := r["result"].(ndArgs)["observation"].(ndArgs)
		if v["correlation"] != "candidate" || v["candidates"].([]any)[0].(ndArgs)["status"] != status {
			t.Fatal(v)
		}
	}
	verify("queued")
	for _, mode := range []string{"control", "strict"} {
		runWorker(t, mode)
	}
	verify("info")
	ndCall(t, s, "netdisco_change_execute", id, "accepted")
	verify("info")
	t.Run("management", func(t *testing.T) { verifyNetdiscoManagement(t, management) })
}

func runWorker(t *testing.T, mode string) {
	t.Helper()
	script, err := os.Open("../../testdata/netdisco/worker.pl")
	if err != nil {
		t.Fatal(err)
	}
	defer script.Close()
	cmd := exec.CommandContext(t.Context(), "docker", "compose", "run", "--rm", "--no-deps", "-T", "--entrypoint", "netdisco-env", "initialize", "perl", "-", mode)
	cmd.Stdin = script
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("worker %s: %v\n%s", mode, err, out)
	}
	t.Logf("worker %s: %s", mode, out)
}

func verifyNetdiscoReads(t *testing.T, base string) *ndFixture {
	t.Helper()
	script, err := os.Open("../../testdata/netdisco/management.pl")
	if err != nil {
		t.Fatal(err)
	}
	defer script.Close()
	cmd := exec.CommandContext(t.Context(), "docker", "compose", "run", "--rm", "--no-deps", "-T", "--entrypoint", "netdisco-env", "initialize", "perl", "-")
	cmd.Stdin = script
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed gateway fixture: %v %s", err, out)
	}
	f := ndManagement(t, base)
	reader := f.privileged(t, "online_read,sensitive_read,netdisco_queue_read,netdisco_user_read")
	names := sessionNames(t, reader)
	if len(names) != 74 {
		t.Fatalf("expected 74 reviewed queries, got %d", len(names))
	}
	reports := reportFixtures()
	if len(reports) != 35 {
		t.Fatalf("expected 35 report fixtures, got %d", len(reports))
	}
	// Match the entire registered catalog even when -run selects just one
	// subtest. Only executed calls should spend the request budget.
	registered := 0
	for _, tool := range names {
		if report, ok := strings.CutPrefix(tool, "netdisco_report_"); ok {
			if _, found := reports[report]; !found {
				t.Fatalf("no fixture for report %s", report)
			}
			registered++
		}
	}
	if registered != len(reports) {
		t.Fatalf("registered %d of %d report fixtures", registered, len(reports))
	}
	budget := rate.NewLimiter(8, 32)
	for _, tool := range names {
		t.Run(tool, func(t *testing.T) {
			if err := budget.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			got := ndCall(t, reader, tool, readFixtureArgs(tool), "ok")
			if report, ok := strings.CutPrefix(tool, "netdisco_report_"); ok {
				checkReportRow(t, got, reports[report])
			}
			b, _ := json.Marshal(got)
			for _, sensitive := range []string{"token_hint", "fixture-only-key", "subaction", "pae_authsess_user", "custom_fields", "INFOSTRING", `"serial"`, `"nbuser"`, `"remote_id"`} {
				if strings.Contains(string(b), sensitive) {
					t.Errorf("unexpected %s in response", sensitive)
				}
			}
		})
	}
	return f
}

// Require the identifying fields to occur together in a single projected
// row, independently of SQL row ordering and other incidental columns.
func reportFixtures() map[string]ndArgs {
	const (
		ip     = "192.0.2.10"
		peer   = "192.0.2.11"
		port   = "Gi1/0/1"
		uplink = "Gi1/0/2"
	)
	return map[string]ndArgs{
		"device_deviceaddrnodns":         {"ip": ip, "alias": "10.89.50.1", "name": "switch-a"},
		"device_devicebylocation":        {"ip": ip, "location": "integration-lab", "vendor": "fixture-vendor"},
		"device_devicednsmismatch":       {"ip": peer, "name": "switch-b", "dns": "old-switch-b.invalid"},
		"device_deviceinventory":         {"ip": ip, "version": "1.0"},
		"device_devicemultipleaddresses": {"ip": ip, "count": 2},
		"device_devicepoestatus":         {"ip": ip, "module": 1, "power": 60000},
		"device_devicesharedaddresses":   {"alias": "10.89.50.1", "count": 2},
		"device_devicesmissingmodeloros": {"ip": peer, "name": "switch-b", "version": nil},
		"device_portutilization":         {"ip": peer, "port_count": 2, "ports_shutdown": 1},
		"device_recentlyaddeddevices":    {"ip": ip, "name": "switch-a.invalid", "version": "1.0"},
		"ip_duplicateprivatenetworks":    {"subnet": "10.89.50.0/24", "count": 2},
		"ip_ipinventory":                 {"ip": "198.51.100.1", "mac": "02:00:00:00:00:01", "active": true},
		"ip_subnets":                     {"subnet": "198.51.100.0/24", "subnet_size": 256, "active": 4},
		"node_nodemultiips":              {"device": ip, "port": port, "mac": "02:00:00:00:00:04", "ip_count": 2},
		"node_nodesdiscovered":           {"device": ip, "port": "Gi1/0/4", "peer_device": "192.0.2.20", "peer_type": "fixture-sensor"},
		"port_duplexmismatch":            {"device": ip, "port": uplink, "peer_device": peer, "peer_port": port, "peer_duplex": "half"},
		"port_halfduplex":                {"device": peer, "port": port, "state": "half"},
		"port_portadmindown":             {"device": peer, "port": "Gi1/0/3", "state": "down"},
		"port_portblocking":              {"device": peer, "port": port, "state": "blocking"},
		"port_portmultinodes":            {"device": ip, "port": port, "mac_count": 2},
		"port_portserrordisabled":        {"device": peer, "port": "Gi1/0/3", "state": "loopback"},
		"port_portssid_summary":          {"ssid": "fixture-wifi", "broadcast": true, "count": 1},
		"port_portssid_detail":           {"device": ip, "port": "Radio0", "ssid": "fixture-wifi"},
		"port_portswithmostvlans":        {"ip": ip, "port": uplink, "vlans": 2},
		"port_portvlanmismatch":          {"device": ip, "peer_device": peer},
		"vlan_devicevlancount":           {"ip": ip, "vlans": 3},
		"vlan_vlaninventory":             {"vlan": 100, "description": "fixture-vlan", "dcount": 1, "pcount": 4},
		"vlan_vlanmultiplenames":         {"vlan": 100, "description": []string{"fixture-vlan", "other-name"}, "dcount": 2, "pcount": 5},
		"vlan_vlansneverconfigured":      {"ip": ip, "vlans": []string{"500"}},
		"vlan_vlansonlyuplinks":          {"ip": ip, "vlans": []string{"300"}},
		"vlan_vlansunused":               {"ip": ip, "vlans": []string{"300"}},
		"wireless_apchanneldist":         {"channel": 36, "ch_count": 1},
		"wireless_apclients":             {"device": ip, "port": "Radio0", "mac_count": 1},
		"wireless_apradiochannelpower":   {"device": ip, "port": "Radio0", "channel": 36, "power": 12},
		"wireless_ssidinventory":         {"ssid": "fixture-wifi", "broadcast": true, "count": 1},
	}
}

func checkReportRow(t *testing.T, doc, want ndArgs) {
	t.Helper()
	page, _ := doc["result"].(ndArgs)
	rows, _ := page["results"].([]any)
	if len(rows) == 0 || page["count"] != float64(len(rows)) || page["truncated"] != false {
		t.Fatalf("expected a complete non-empty report: %v", page)
	}
	expected, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range rows {
		row, _ := item.(ndArgs)
		got := ndArgs{}
		for key := range want {
			if value, found := row[key]; found {
				got[key] = value
			}
		}
		// Netdisco aggregates the two VLAN mismatch endpoints without
		// specifying a stable order.
		if _, ok := row["peer_vlans"]; ok && got["device"] == want["peer_device"] {
			got["device"], got["peer_device"] = got["peer_device"], got["device"]
		}
		value, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(value, expected) {
			return
		}
	}
	t.Fatalf("no row matched %s, got %v", expected, rows)
}

func verifyNetdiscoManagement(t *testing.T, f *ndFixture) {
	t.Helper()
	writer := f.privileged(t, managementGrants)
	for _, tc := range []struct {
		action string
		args   ndArgs
		want   string
	}{
		{"field_write", ndArgs{"field": "owner", "value": "net-mcp-fixture"}, "verified"},
		{"macsuck", ndArgs{}, "accepted"},
		{"queue_delete", ndArgs{"action": "macsuck"}, "accepted"},
		{"arpnip", ndArgs{}, "accepted"},
		{"queue_delete", ndArgs{"action": "arpnip"}, "accepted"},
		{"queue_delete", ndArgs{"backend": "no-such-backend"}, "accepted"},
		{"import_nodes", ndArgs{"nodes": []any{ndArgs{"mac": "02:00:00:00:00:99", "port": "Gi1/0/1", "vlan": 0}}}, "accepted"},
		{"import_arps", ndArgs{"arps": []any{ndArgs{"mac": "02:00:00:00:00:99", "ip": "198.51.100.99", "dns": "sensor.invalid"}}}, "accepted"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			tc.args["device_id"] = "sw1"
			tc.args["request_id"] = "lab-" + tc.action
			id := f.approved(t, writer, tc.action, tc.args)
			tool := "netdisco_" + tc.action + "_change_"
			ndCall(t, writer, tool+"execute", id, tc.want)
			result := ndCall(t, writer, tool+"verify", id, tc.want)["result"].(ndArgs)
			obs := result["observation"].(ndArgs)
			switch tc.action {
			case "field_write":
				if obs["matches"] != true {
					t.Fatal("field not applied")
				}
			case "queue_delete":
				expected := float64(1)
				if tc.args["backend"] != nil {
					expected = 0
				}
				if result["deleted_jobs"] != expected || obs["remaining_jobs"] != float64(0) {
					t.Fatal(result)
				}
			default:
				if obs["correlation"] != "candidate" {
					t.Fatal(obs)
				}
			}
		})
	}
	id := f.approved(t, writer, "token_issue", ndArgs{"request_id": "issue", "username": "sensor"})
	f.collectToken(t, id)
	ndCall(t, writer, "netdisco_token_issue_change_verify", id, "verified")
	revoke := f.approved(t, writer, "token_revoke", ndArgs{"request_id": "revoke", "username": "sensor"})
	ndCall(t, writer, "netdisco_token_revoke_change_execute", revoke, "verified")
}
