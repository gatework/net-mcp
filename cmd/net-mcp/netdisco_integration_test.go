//go:build integration

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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
		{"VLAN", "port_issues", ndArgs{"kind": "vlan_mismatch"}, "results"},
		{"disabled", "port_issues", ndArgs{"kind": "error_disabled"}, "results"},
		{"STP", "port_issues", ndArgs{"kind": "stp_blocking"}, "results"},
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
