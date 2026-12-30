package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	environment "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
)

func TestStdioReadPermissions(t *testing.T) {
	for _, profile := range []string{"default", "compact", "baseline-ai", "full"} {
		for _, grant := range []string{"", "sensitive_read"} {
			t.Run(profile+"/"+grant, func(t *testing.T) {
				ctx, s, _ := dialCatalog(t, grant, profile)
				tools := make(map[string]*mcp.Tool)
				for tool, err := range s.Tools(ctx, nil) {
					if err != nil {
						t.Fatal(err)
					}
					tools[tool.Name] = tool
				}
				check := func(id, permission string) {
					t.Helper()
					module, _, _ := strings.Cut(id, ".")
					res, err := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: "gatework://capabilities/" + module})
					if err != nil || len(res.Contents) != 1 {
						t.Fatalf("%s directory: %v", module, err)
					}
					var dir struct {
						Operations []struct{ Operation, Effect, Permission string }
					}
					if err := json.Unmarshal([]byte(res.Contents[0].Text), &dir); err != nil {
						t.Fatal(err)
					}
					want := permission == "read" || grant == permission
					found := false
					for _, op := range dir.Operations {
						if op.Operation != id {
							continue
						}
						found = true
						if op.Effect != "read" || op.Permission != permission {
							t.Errorf("%s directory effect=%q permission=%q", id, op.Effect, op.Permission)
						}
					}
					tool := tools[strings.ReplaceAll(id, ".", "_")]
					if found != want || (tool != nil) != want {
						t.Errorf("%s visible in directory=%v tools=%v want=%v", id, found, tool != nil, want)
					}
					if tool != nil && (tool.Meta["gatework.dev/effect"] != "read" || tool.Meta["gatework.dev/permission"] != permission) {
						t.Errorf("%s tool metadata %v", id, tool.Meta)
					}
					if profile == "compact" || profile == "default" {
						reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_search", Arguments: map[string]any{"query": id}})
						if err != nil || reply.IsError {
							t.Fatalf("search %s: %v", id, err)
						}
						hits := reply.StructuredContent.(map[string]any)["matches"].([]any)
						if !want && len(hits) != 0 || want && (len(hits) != 1 || hits[0].(map[string]any)["permission"] != permission) {
							t.Errorf("%s search does not match the directory", id)
						}
					}
				}
				if profile != "baseline-ai" {
					check("netops.port.check", "sensitive_read")
				}
				if profile != "full" {
					check("baseline.rules", "read")
					check("baseline.assess", "sensitive_read")
				}
				check("baseline.model", "sensitive_read")
			})
		}
	}
}

func TestStdioSwitchMaintenance(t *testing.T) {
	for _, grant := range []string{"", "sensitive_read"} {
		t.Run("compact/"+grant, func(t *testing.T) {
			ctx, s, home := dialCatalog(t, grant, "compact")
			search := func(query string) []any {
				t.Helper()
				reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_search", Arguments: map[string]any{"query": query}})
				if err != nil || reply.IsError {
					t.Fatalf("search %s: %v", query, err)
				}
				return reply.StructuredContent.(map[string]any)["matches"].([]any)
			}
			hits := search("明天检修 SW01 GE1/0/1 会影响谁")
			if len(hits) != 1 || hits[0].(map[string]any)["operation"] != "swtele.impact" || !strings.Contains(hits[0].(map[string]any)["description"].(string), "maintenance=true") {
				t.Fatal(hits)
			}
			if got := search("swtele.device.detail"); (len(got) == 1) != (grant != "") || len(got) > 0 && got[0].(map[string]any)["permission"] != "sensitive_read" {
				t.Fatal(got)
			}
			call := func(operation string, in map[string]any) *mcp.CallToolResult {
				t.Helper()
				reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_read", Arguments: map[string]any{"operation": operation, "arguments": in}})
				if err != nil {
					t.Fatal(err)
				}
				return reply
			}
			reply := call("swtele.impact", map[string]any{"maintenance": true, "target": "SW01", "vlan": 4095})
			if !reply.IsError || !strings.Contains(reply.Content[0].(*mcp.TextContent).Text, "invalid_arguments") {
				t.Fatal("unvalidated maintenance request", reply)
			}
			batch := switchBatch(t, home)
			reply = call("swtele.impact", map[string]any{"maintenance": true, "environment": "lab", "batch": batch, "target": "SW01", "port": "GE1/0/1", "vlan": 100})
			if reply.IsError {
				t.Fatal(reply.Content[0].(*mcp.TextContent).Text)
			}
			actions, _ := reply.Meta["gatework.dev/next_actions"].([]any)
			if len(actions) != 1 {
				t.Fatalf("expected one detail action: %s", reply.Content[0].(*mcp.TextContent).Text)
			}
			next := actions[0].(map[string]any)
			input := next["arguments"].(map[string]any)
			args := input["arguments"].(map[string]any)
			if next["tool"] != "netops_operation_read" || input["operation"] != "swtele.impact" || args["environment"] != "lab" || args["batch"] != batch || args["detail"] != true || args["maintenance"] != true || args["vlan"] != float64(100) || args["target"] != nil || args["device-key"] == nil {
				t.Fatalf("lost assessment context: %v", next)
			}
			detail := call("swtele.impact", args)
			if body := detail.Content[0].(*mcp.TextContent).Text; detail.IsError || strings.Contains(body, "192.0.2.1") || !strings.Contains(body, `"service_verified":false`) {
				t.Fatal(body)
			}
			reply = call("swtele.device.detail", map[string]any{"unknown": "PRIVATE"})
			body := reply.Content[0].(*mcp.TextContent).Text
			if !reply.IsError || strings.Contains(body, "PRIVATE") || strings.Contains(body, "tool_unavailable") != (grant == "") {
				t.Fatal(body)
			}
			reply = call("swtele.device.detail", map[string]any{"environment": "lab", "batch": batch, "target": "192.0.2.1"})
			body = reply.Content[0].(*mcp.TextContent).Text
			if reply.IsError != (grant == "") || strings.Contains(body, "192.0.2.1") != (grant != "") {
				t.Fatal(body)
			}
		})
	}
}

func switchBatch(t *testing.T, home string) string {
	t.Helper()
	env := bootstrap.Env{Home: home, App: "swtele", Environ: map[string]string{"GATEWORK_CONFIG_HOME": filepath.Join(home, "conf"), "GATEWORK_DATA_HOME": filepath.Join(home, "data")}}
	dir := filepath.Join(home, "conf", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := (store.CollectionLayout{Root: env.ToolDir("lab")}).Open(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	d := swtele.New(device.Device{ID: "SW01", Mgmt: netip.MustParseAddr("192.0.2.1"), Site: "west"}, at)
	p := d.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	d.Collect(swtele.DimInterfaces, at)
	m, err := db.Save(t.Context(), at, "maintenance", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m.Batch
}

// The same MAC learned on two VLANs cannot identify a unique access port.
// Replay both choices through the advertised stdio arguments.
func TestStdioSwitchVLAN(t *testing.T) {
	ctx, session, home := dialCatalog(t, allFabricFields, "compact")
	at := time.Now().UTC()
	d := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c", Site: "west"}
	c := capture.Capture{Host: d.Mgmt}
	r := cache.Receipt{Device: d, Stored: true, Source: cache.SourceCollected}
	for _, dim := range []string{"arp", "mac"} {
		o := capture.Output{Command: "display " + dim, Raw: "fixture", RecordedAt: at}
		c.Outputs = append(c.Outputs, o)
		r.Dimensions = append(r.Dimensions, cache.SummarizeCommands(evidence.Dimension(dim), []cache.CommandReceipt{{Command: o.Command, Digest: o.Digest(), ObservedAt: at, Source: cache.SourceCollected}}))
	}
	m, err := environment.AttestedMember(r, c)
	if err != nil {
		t.Fatal(err)
	}
	const ip, mac = "192.0.2.45", "00:11:22:33:44:55"
	for vlan, port := range map[int]string{100: "GE1/0/1", 200: "GE1/0/2"} {
		key := r.DeviceKey()
		m.Locations = append(m.Locations,
			environment.Location{DeviceKey: key, ObservationID: environment.ObservationID("pair", key, 0), Kind: "arp_binding", Subject: ip, Location: mac, ObservedAt: at, VLAN: vlan, VRF: "blue"},
			environment.Location{DeviceKey: key, ObservationID: environment.ObservationID("pair", key, 1), Kind: "mac_forwarding_port", Subject: mac, Location: port, ObservedAt: at, VLAN: vlan},
		)
	}
	if err := environment.Publish(ctx, bootstrap.VersionedDir(filepath.Join(home, "data")), "lab", environment.Collection{ID: "pair", Module: "swtele", Started: at, Finished: at, Devices: []environment.Member{m}}); err != nil {
		t.Fatal(err)
	}
	query := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		out, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "netops_locate", Arguments: args})
		if err != nil || out.IsError {
			t.Fatalf("locate: %v %v", out, err)
		}
		return out
	}
	reply := query(map[string]any{"environment": "lab", "collection": "pair", "target": ip})
	actions, _ := reply.Meta["gatework.dev/next_actions"].([]any)
	if len(actions) != 2 || reply.StructuredContent.(map[string]any)["status"] != "partial" {
		t.Fatal(reply.Content[0].(*mcp.TextContent).Text)
	}
	for _, next := range actions {
		a := next.(map[string]any)
		args := a["arguments"].(map[string]any)
		if a["tool"] != "netops_locate" || args["site"] != "west" || args["collection"] != "pair" || args["environment"] != "lab" || args["vrf"] != "blue" {
			t.Fatal(a)
		}
		doc := query(args).StructuredContent.(map[string]any)
		rows := doc["result"].([]any)
		if doc["status"] != "ok" || len(rows) != 2 || rows[1].(map[string]any)["vlan"] != args["vlan"] {
			t.Fatal(doc)
		}
	}
}
