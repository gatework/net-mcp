package main

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

// Exercise the actual subprocess. Read discovery and a model without an
// inventory, credentials or network, then publish a second generation.
func TestStdioPinnedModel(t *testing.T) {
	ctx, session, home := dialFixture(t, "sensitive_read,"+allFabricFields)
	seen := map[string]bool{}
	for r, err := range session.Resources(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		module := strings.TrimPrefix(r.URI, "gatework://capabilities/")
		got, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: r.URI})
		if err != nil || len(got.Contents) != 1 {
			t.Fatalf("read %s: %v", r.URI, err)
		}
		text := got.Contents[0].Text
		if !json.Valid([]byte(text)) || strings.Contains(text, `"effect":"collect"`) {
			t.Fatalf("invalid read-only directory %s", module)
		}
		seen[module] = strings.Contains(text, `"operation":"`+module+`.model"`) && strings.Contains(text, `"tables":[`)
	}
	call := func(name string, args map[string]any, status string) map[string]any {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		doc, ok := result.StructuredContent.(map[string]any)
		if !ok || doc["status"] != status || result.IsError {
			t.Fatalf("%s: %v", name, doc)
		}
		b, err := json.Marshal(doc)
		if err != nil || strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), "show nve") {
			t.Fatalf("unsafe response %s", name)
		}
		return doc
	}
	names := sessionNames(t, session)
	for _, domain := range []string{"fabric", "swtele", "wireless", "baseline"} {
		if !seen[domain] {
			t.Errorf("missing model directory %s", domain)
		}
		call(domain+"_collections", map[string]any{"environment": "lab"}, "partial")
		if slices.Contains(names, domain+"_refresh") {
			t.Errorf("ungranted refresh published for %s", domain)
		}
		if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: domain + "_refresh", Arguments: map[string]any{"select": []string{"id=leaf"}}}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("ungranted refresh registered for %s", domain)
		}
	}
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.17"), Platform: "cisco_nxos", Name: "PRIVATE"}
	at := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	const cmd = "show nve vni"
	c := capture.Capture{Host: d.Mgmt, Prompt: "PRIVATE", Outputs: []capture.Output{{Command: cmd, Raw: "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10100 UnicastBGP Up CP L2 [100] SA\nnve1 50000 n/a Down CP L3 [PRIVATE]\n", RecordedAt: at}}}
	rc := ops.Receipt(d, ops.CommandSet{"nve_vnis": {cmd}}, []evidence.Dimension{"nve_vnis"}, c, cache.SourceCollected, nil)
	rc.Stored = true
	member, err := environment.AttestedMember(rc, c)
	if err != nil {
		t.Fatal(err)
	}
	batch := environment.Collection{ID: "first", Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{member}}
	publish := func() {
		t.Helper()
		if err := environment.Publish(ctx, bootstrap.VersionedDir(filepath.Join(home, "data")), "lab", batch); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	args := map[string]any{"environment": "lab", "limit": 1}
	rows := call("fabric_collections", args, "ok")["result"].(map[string]any)["collections"].([]any)
	args["collection_id"] = rows[0].(map[string]any)["collection_id"]
	members := call("fabric_members", args, "ok")["result"].(map[string]any)["members"].([]any)
	args["device_key"] = members[0].(map[string]any)["device_key"]
	rebuilt := call("fabric_reproject", args, "partial")
	rowsPage := rebuilt["result"].(map[string]any)
	if rowsPage["parser_version"] != "fabric.observation/1" || rowsPage["total"] != float64(2) || len(rebuilt["evidence"].([]any)) != 2 {
		t.Fatalf("missing rebuilt evidence: %v", rebuilt)
	}
	first := call("fabric_model", args, "ok")
	page := first["result"].(map[string]any)
	if page["total"] != float64(2) || page["next_offset"] != float64(1) || len(first["evidence"].([]any)) != 2 {
		t.Fatalf("wrong page %v", page)
	}
	batch.ID = "newer"
	batch.Finished = at.Add(time.Hour)
	batch.Devices = nil
	publish()
	again := call("fabric_model", args, "ok")
	if first["request_id"] == again["request_id"] {
		t.Fatal("reused request id")
	}
	delete(first, "request_id")
	delete(again, "request_id")
	if !sameJSON(first, again) {
		t.Fatal("publication changed pinned page")
	}
	args["offset"] = page["next_offset"]
	tail := call("fabric_model", args, "ok")["result"].(map[string]any)
	if tail["next_offset"] != nil || tail["rows"].([]any)[0].(map[string]any)["up"] != false {
		t.Fatalf("page %v", tail)
	}
	args["collection_id"] = "newer"
	call("fabric_model", args, "partial")
}

// Changes to the input, output or permission of one of the evidence
// operations require reviewing the published binding for that operation.
func TestReviewedReplayAccess(t *testing.T) {
	t.Parallel()
	rules := reviewedAccessRules(t)
	expected := map[string]string{}
	for _, module := range []string{"fabric", "wireless", "baseline", "swtele"} {
		for _, action := range []string{"collections", "members", "model", "current"} {
			expected[module+"."+action] = "read"
		}
		expected[module+".refresh"] = "collect"
	}
	expected["fabric.reproject"] = "read"
	expected["wireless.reproject"] = "read"
	expected["baseline.model"] = "sensitive_read"
	for _, module := range httpModules {
		for _, op := range module.operations("fixture", "artifacts") {
			want, ok := expected[op.ID]
			if !ok {
				continue
			}
			permission, scope := op.ManagedAccess()
			resource := "environment"
			if op.ID == "fabric.collections" {
				resource = "device_filter"
			}
			if want == "collect" {
				resource = "observation"
			} else if op.ID == "fabric.collections" {
				resource = "device_filter"
			}
			if permission != want || scope != resource || !slices.Equal(rules[op.ID], []string{server.AccessFingerprint(op), permission, scope}) {
				t.Errorf("%s differs from its reviewed contract", op.ID)
			}
			delete(expected, op.ID)
		}
	}
	if len(expected) > 0 {
		t.Fatalf("missing reviewed operations: %v", expected)
	}
}
