package main

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestWirelessScopedDirectory(t *testing.T) {
	base, socket := startManagedFixture(t, true)
	dir := os.Getenv("GATEWORK_CONFIG_HOME")
	controllers := wirelessControllers()
	wirelessInventory(t, dir)
	at := time.Now().UTC()
	batch := environment.Collection{Module: "wireless", ID: "two-controllers", Started: at, Finished: at}
	for _, d := range controllers {
		batch.Devices = append(batch.Devices, environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable}})
	}
	if err := environment.Publish(t.Context(), bootstrap.VersionedDir(os.Getenv("GATEWORK_DATA_HOME")), "default", batch); err != nil {
		t.Fatal(err)
	}
	token := fixtureToken(t, socket, "bob", "--module", "wireless", "--permission", "read", "--scope", "site=west")
	scoped := testSession(t, base+wirelessEndpoint, token.Secret)
	names := sessionNames(t, scoped)
	for _, id := range []string{"coverage", "redundancy", "patrol", "collection_resolve", "controller_list", "controller_get", "ap_list", "ap_get", "ap_check", "ap_peers", "radio_list", "bss_list", "client_list",
		"config_aps", "config_services", "radio_check", "service_check",
		"client_associations", "client_diagnose", "auth_sessions", "assessment_list", "risk_summary", "risk_list", "risk_compare"} {
		if !slices.Contains(names, "wireless_"+id) {
			t.Errorf("missing scoped tool %s", id)
		}
	}
	checkPrompts(t.Context(), t, scoped, names, "wireless_", 7)
	for _, id := range []string{"wireless_refresh", "wireless_change_plan", "wireless_collect", "wireless_members", "wireless_current", "wireless_model"} {
		if slices.Contains(names, id) {
			t.Errorf("unexpected tool %s", id)
		}
	}
	west, east := cache.DeviceKey(controllers[0], ""), cache.DeviceKey(controllers[1], "")
	call := func(client *mcp.ClientSession, tool string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		reply, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(reply)
		if err != nil || strings.Contains(string(b), east) || strings.Contains(string(b), "192.0.2.11") {
			t.Fatalf("out-of-scope identifier in %s", tool)
		}
		return reply
	}
	compact := testSession(t, base+"/mcp", token.Secret)
	match := call(compact, "netops_operation_search", map[string]any{"query": "wireless.controller.list"})
	hits, _ := match.StructuredContent.(map[string]any)["matches"].([]any)
	if match.IsError || len(hits) != 1 || hits[0].(map[string]any)["usage"] != "wireless inspect controller list" {
		t.Fatal("missing scoped search route", hits)
	}
	for _, result := range []*mcp.CallToolResult{
		call(scoped, "wireless_controller_list", map[string]any{"limit": 1}),
		call(compact, "netops_operation_read", map[string]any{"operation": "wireless.controller.list", "arguments": map[string]any{"limit": 1}}),
	} {
		doc := result.StructuredContent.(map[string]any)
		page, ok := doc["result"].(map[string]any)
		if result.IsError || !ok || page["total"] != float64(1) || page["next_offset"] != nil || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, west) {
			t.Fatalf("incorrect scoped page: %v", doc)
		}
	}
	denied := call(scoped, "wireless_controller_get", map[string]any{"collection_id": batch.ID, "device_key": east})
	doc := denied.StructuredContent.(map[string]any)
	if doc["status"] != "partial" || doc["result"] != nil || !strings.Contains(denied.Content[0].(*mcp.TextContent).Text, "collection_unavailable") {
		t.Fatal("out-of-scope response should look like an absent batch", doc)
	}
	for _, id := range []string{"config.aps", "config.services", "ap.check", "ap.peers", "radio.check", "service.check", "risk.summary"} {
		args := map[string]any{"collection_id": batch.ID, "device_key": east}
		switch id {
		case "radio.check", "ap.peers":
			args["ap_key"] = "unavailable-ap"
		case "service.check":
			args["target"] = "02:00:5e:20:00:11"
		}
		for _, reply := range []*mcp.CallToolResult{
			call(scoped, "wireless_"+strings.ReplaceAll(id, ".", "_"), args),
			call(compact, "netops_operation_read", map[string]any{"operation": "wireless." + id, "arguments": args}),
		} {
			result, ok := reply.StructuredContent.(map[string]any)
			if !ok || result["status"] != "partial" || result["result"] != nil || !strings.Contains(reply.Content[0].(*mcp.TextContent).Text, "collection_unavailable") {
				t.Fatalf("%s must not reveal an inaccessible controller", id)
			}
		}
	}
	publishSharedIP(t, os.Getenv("GATEWORK_DATA_HOME"), "default")
	t.Run("full", func(t *testing.T) { checkSharedIP(t, scoped, false, true) })
	t.Run("compact", func(t *testing.T) { checkSharedIP(t, compact, true, true) })
}

func wirelessControllers() []device.Device {
	return []device.Device{
		{ID: "ac1", Platform: "h3c_wireless", Site: "west", Mgmt: netip.MustParseAddr("192.0.2.10")},
		{ID: "ac2", Platform: "h3c_wireless", Site: "east", Mgmt: netip.MustParseAddr("192.0.2.11")},
	}
}

func wirelessInventory(t *testing.T, dir string) {
	t.Helper()
	inventory := "devices:\n  - {id: ac1, platform: h3c_wireless, site: west, mgmt: 192.0.2.10}\n  - {id: ac2, platform: h3c_wireless, site: east, mgmt: 192.0.2.11}\n"
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte(inventory), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWirelessStdioFollowups(t *testing.T) {
	for _, mode := range []string{"full", "compact"} {
		t.Run(mode, func(t *testing.T) {
			_, session, home := dialCatalog(t, "", mode)
			dir := filepath.Join(home, "conf", "environments")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wirelessInventory(t, dir)
			publishSharedIP(t, filepath.Join(home, "data"), "lab")
			checkSharedIP(t, session, mode == "compact", false)
		})
	}
}

func publishSharedIP(t *testing.T, data, env string) {
	t.Helper()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	batch := environment.Collection{Module: "wireless", ID: "ip-conflict", Started: at, Finished: at}
	for _, d := range wirelessControllers() {
		ap := "Total number of APs: 1\nAP name: A\nAP ID: 7\nState: Run\nBackup type: Master\nModel: LAB\nSerial ID: LAB-ONE\nMAC address: 0200-5e20-0010\nIP address: 198.51.100.20\n"
		raw := "Total number of clients: 2\n MAC address : 0200-0000-0010\n IPv4 address : 192.0.2.100\n AP name : A\n Radio ID : 1\n MAC address : 0200-0000-0020\n IPv4 address : 192.0.2.100\n AP name : B\n Radio ID : 1\n"
		if d.Site == "east" {
			ap = strings.Replace(ap, "Master", "Backup", 1)
			raw = strings.ReplaceAll(raw, "0200-0000-", "0200-1234-")
		}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: h3c.CommandClients, Raw: raw, RecordedAt: at},
			{Command: h3c.CommandAccessPoints, Raw: ap, RecordedAt: at},
		}}
		receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints}, c, cache.SourceCollected, nil)
		batch.Devices = append(batch.Devices, environment.Member{Device: d, Capture: c, Receipt: receipt})
	}
	if err := environment.Publish(t.Context(), bootstrap.VersionedDir(data), env, batch); err != nil {
		t.Fatal(err)
	}
}

// Follow the actual projected actions, without reconstructing a target or
// adding environment, authorization or device filters on later calls.
func checkSharedIP(t *testing.T, session *mcp.ClientSession, compact, managed bool) {
	t.Helper()
	checkWirelessDirectory(t, session, compact, managed)
	type obj = map[string]any
	controllers := wirelessControllers()
	east := cache.DeviceKey(controllers[1], "")
	invoke := func(tool string, args obj) *mcp.CallToolResult {
		t.Helper()
		reply, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil || reply.IsError {
			t.Fatalf("%s: %v %+v", tool, err, reply)
		}
		b, err := json.Marshal(reply)
		if err != nil || strings.Contains(string(b), "02:00:12:34") || strings.Contains(string(b), east) {
			t.Fatal("out-of-scope observation in", tool)
		}
		return reply
	}
	read := func(id string, args obj) *mcp.CallToolResult {
		t.Helper()
		if compact {
			return invoke("netops_operation_read", obj{"operation": id, "arguments": args})
		}
		return invoke(strings.ReplaceAll(id, ".", "_"), args)
	}
	if managed {
		checkWirelessSelectors(t, read, cache.DeviceKey(controllers[0], ""))
	}
	follow := func(reply *mcp.CallToolResult, id string) *mcp.CallToolResult {
		t.Helper()
		links, _ := reply.StructuredContent.(obj)["next_actions"].([]any)
		if compact {
			links, _ = reply.Meta["gatework.dev/next_actions"].([]any)
		}
		for _, v := range links {
			link := v.(obj)
			args := link["arguments"].(obj)
			if compact && args["operation"] == id {
				if link["tool"] != "netops_operation_read" || link["effect"] != "read" {
					t.Fatalf("unexpected compact route: %v", link)
				}
				return invoke(link["tool"].(string), args)
			}
			if !compact && link["operation"] == id {
				return read(id, args)
			}
		}
		t.Fatalf("missing %s in %v", id, links)
		return nil
	}
	if managed {
		patrol := read("wireless.patrol", obj{})
		page := patrol.StructuredContent.(obj)["result"].(obj)
		report := page["reports"].([]any)[0].(obj)
		c := report["coverage"].(obj)
		if c["selected"] != float64(1) || c["members"] != float64(1) || c["latest"].(obj)["members"] != float64(1) {
			t.Fatalf("unexpected patrol scope: %v", c)
		}
		ref, ok := c["reference"].(obj)
		if !ok || ref["members"] != float64(1) || ref["objects"] != float64(1) || ref["observations"] != float64(1) {
			t.Fatalf("hidden controller affected reference: %v", c)
		}
		next := follow(patrol, "wireless.controller.list")
		if next.StructuredContent.(obj)["result"].(obj)["total"] != float64(1) {
			t.Fatal("patrol follow-up changed scope")
		}
	}
	q := obj{"collection_id": "ip-conflict", "target": "192.0.2.100"}
	if !managed {
		q["environment"], q["device_key"] = "lab", cache.DeviceKey(controllers[0], "")
	}
	direct := read("wireless.client.diagnose", maps.Clone(q)).StructuredContent.(obj)["result"].(obj)
	if direct["total"] != float64(2) || !slices.Contains(direct["gaps"].([]any), "ambiguous_association") {
		t.Fatalf("invalid shared IP fixture: %v", direct)
	}
	q["limit"] = 1
	start := read("wireless.client.list", q)
	for offset, page := range []*mcp.CallToolResult{start, follow(start, "wireless.client.list")} {
		list := page.StructuredContent.(obj)["result"].(obj)
		if list["offset"] != float64(offset) || list["total"] != float64(2) {
			t.Fatalf("incorrect page %d: %v", offset, list)
		}
		assoc := follow(page, "wireless.client.associations")
		diagnosis := follow(assoc, "wireless.client.diagnose")
		doc := diagnosis.StructuredContent.(obj)
		if !reflect.DeepEqual(doc["result"], direct) || len(doc["next_actions"].([]any)) != 0 || diagnosis.Meta["gatework.dev/next_actions"] != nil {
			t.Fatalf("offset %d lost the original IP conflict: %v", offset, doc)
		}
	}
}

// Only the western controller is authorized. The eastern controller has a
// matching AP on a backup tunnel that must not affect the projected result.
func checkWirelessSelectors(t *testing.T, read func(string, map[string]any) *mcp.CallToolResult, west string) {
	t.Helper()
	type obj = map[string]any
	page := func(operation string, args obj) obj {
		t.Helper()
		doc := read("wireless."+operation, args).StructuredContent.(obj)
		result, ok := doc["result"].(obj)
		if !ok {
			t.Fatalf("missing %s result: %v", operation, doc)
		}
		return result
	}
	one := func(operation string, args obj) obj {
		t.Helper()
		p := page(operation, args)
		rows, _ := p["rows"].([]any)
		if p["total"] != float64(1) || len(rows) != 1 {
			t.Fatalf("expected one %s row: %v", operation, p)
		}
		return rows[0].(obj)
	}
	if one("coverage", obj{})["device_key"] != west {
		t.Fatal("coverage exceeded the visible scope")
	}
	for _, query := range []obj{{}, {"collection_id": "ip-conflict"}} {
		pair := one("redundancy", query)
		if pair["selected"] != float64(1) || pair["members"] != float64(1) || pair["paired"] != float64(0) || pair["role_conflicts"] != float64(0) {
			t.Fatalf("hidden peer affected redundancy counts for %v", query)
		}
	}
	if one("controller.list", obj{"mgmt_ip": "192.0.2.10"})["device_key"] != west {
		t.Fatal("incorrect management IP selection")
	}
	choice := one("collection.resolve", obj{"operation": "ap.list"})
	if choice["devices"] != float64(1) || choice["collection_id"] != "ip-conflict" {
		t.Fatalf("collection includes unauthorized controllers: %v", choice)
	}
	args := obj{"collection_id": "ip-conflict", "ap_id": 7, "ap_ip": "198.51.100.20", "inventory_only": true}
	selected := page("ap.list", args)
	if selected["unique"] != true || selected["total"] != float64(1) {
		t.Fatalf("incorrect AP selection: %v", selected)
	}
	ap := selected["rows"].([]any)[0].(obj)["object"].(obj)
	peer := one("ap.peers", obj{"collection_id": "ip-conflict", "device_key": west, "ap_key": ap["ap_key"]})
	if peer["relation"] != "unverified" || peer["peer"] != nil {
		t.Fatalf("hidden controller affected peer result: %v", peer)
	}
	for _, id := range []string{"risk.summary", "risk.list"} {
		p := page(id, obj{"collection_id": "ip-conflict", "confirmation": "observed"})
		if scope := p["scope"].(obj); scope["devices"] != float64(1) || scope["confirmation"] != "observed" {
			t.Fatalf("%s changed scope: %v", id, scope)
		}
	}
}

func checkWirelessDirectory(t *testing.T, session *mcp.ClientSession, compact, managed bool) {
	t.Helper()
	reply, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "gatework://capabilities/wireless"})
	if err != nil || len(reply.Contents) != 1 {
		t.Fatalf("wireless capabilities: %v", err)
	}
	var directory struct {
		Operations []struct {
			Operation, Tool, Effect, Permission string
			Inputs, Required                    []string
		}
	}
	if err := json.Unmarshal([]byte(reply.Contents[0].Text), &directory); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range directory.Operations {
		if managed && (item.Effect != "read" || item.Permission != "read" || slices.Contains(item.Inputs, "environment")) {
			t.Fatalf("managed resource exceeds read grant: %+v", item)
		}
		var selector string
		var needBatch, needTarget bool
		switch item.Operation {
		case "wireless.coverage":
			selector = "device_key"
		case "wireless.redundancy":
			selector = "collection_id"
		case "wireless.client.list", "wireless.client.associations", "wireless.client.diagnose":
			selector = "target"
			needBatch = true
			needTarget = item.Operation != "wireless.client.list"
		default:
			continue
		}
		want := strings.ReplaceAll(item.Operation, ".", "_")
		if compact {
			want = "netops_operation_read"
		}
		if item.Tool != want || !slices.Contains(item.Inputs, selector) || slices.Contains(item.Inputs, "environment") == managed ||
			slices.Contains(item.Required, "collection_id") != needBatch || slices.Contains(item.Required, "target") != needTarget ||
			slices.Contains(item.Required, "device_key") {
			t.Fatalf("incorrect projected contract: %+v", item)
		}
		seen[item.Operation] = true
	}
	if len(seen) != 5 {
		t.Fatal("incomplete wireless directory", seen)
	}
}
